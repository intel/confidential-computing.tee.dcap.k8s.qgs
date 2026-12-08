// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! HTTP transport for Intel PCS: base URL, shared client, error responses and rate limiting.

use anyhow::{Context, Result};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tracing::error;
use url::Url;

/// Intel PCS API version used by this client.
const INTEL_PCS_API_VERSION: u8 = 4;

/// Intel PCS API base URL (with trailing slash for proper join behavior).
const INTEL_PCS_API_HOST: &str = "https://api.trustedservices.intel.com/";

fn pcs_base_url(environment: &str) -> Url {
    let host = Url::parse(INTEL_PCS_API_HOST).expect("Invalid Intel PCS API host");
    host.join(&format!(
        "{environment}/certification/v{INTEL_PCS_API_VERSION}/"
    ))
    .expect("Invalid Intel PCS API base URL")
}

pub(super) static PCS_BASE_SGX_URL: LazyLock<Url> = LazyLock::new(|| pcs_base_url("sgx"));
pub(super) static PCS_BASE_TDX_URL: LazyLock<Url> = LazyLock::new(|| pcs_base_url("tdx"));

/// Connection timeout for Intel PCS API requests.
const PCS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Overall per-request timeout for Intel PCS API requests.
const PCS_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Delay assumed when Intel PCS returns 429 without a usable `Retry-After` header.
const DEFAULT_RATE_LIMIT_RETRY_AFTER: Duration = Duration::from_secs(60);

/// Upper bound for a `Retry-After` delay requested by Intel PCS.
const MAX_RATE_LIMIT_RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// Intel PCS rejected a request with 429 Too Many Requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcsRateLimited {
    /// How long to wait before sending any further PCS requests.
    pub retry_after: Duration,
}

impl std::fmt::Display for PcsRateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Intel PCS API rate limit exceeded, retry after {}s",
            self.retry_after.as_secs()
        )
    }
}

impl std::error::Error for PcsRateLimited {}

/// Intel PCS rejected a request with an error status other than 429.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcsApiError {
    status: reqwest::StatusCode,
    error_code: String,
    error_message: String,
}

impl PcsApiError {
    /// Whether PCS rejected the request itself (4xx), so resending it unchanged won't help.
    pub fn is_client_error(&self) -> bool {
        self.status.is_client_error()
    }
}

impl std::fmt::Display for PcsApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Intel PCS API request failed: {} (Error-Code: {}, Error-Message: {})",
            self.status, self.error_code, self.error_message
        )
    }
}

impl std::error::Error for PcsApiError {}

/// Holds back all Intel PCS requests after PCS rate limited the registrar.
#[derive(Debug, Default)]
pub struct PcsPause {
    until: Option<Instant>,
}

impl PcsPause {
    /// Pauses PCS requests for `duration` from `now`; never shortens an existing pause.
    pub fn pause(&mut self, now: Instant, duration: Duration) {
        let until = now + duration;
        self.until = Some(self.until.map_or(until, |current| current.max(until)));
    }

    /// Returns the remaining pause, if any.
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.until
            .filter(|until| *until > now)
            .map(|until| until - now)
    }
}

/// Builds the shared HTTP client used by all PCS registration modes.
pub fn build_pcs_http_client() -> Result<reqwest::Client> {
    // Create HTTP client for Intel PCS API with retry on connection errors and 5xx.
    // 429 is not retried here: it pauses all PCS requests for the Retry-After delay instead.
    let retry_policy = reqwest::retry::for_host("api.trustedservices.intel.com")
        .max_retries_per_request(3)
        .classify_fn(|req_rep| {
            let retryable = req_rep.error().is_some()
                || req_rep
                    .status()
                    .map(|s| s.is_server_error())
                    .unwrap_or(false);
            if retryable {
                req_rep.retryable()
            } else {
                req_rep.success()
            }
        });

    reqwest::Client::builder()
        .retry(retry_policy)
        .connect_timeout(PCS_CONNECT_TIMEOUT)
        .timeout(PCS_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed to build Intel PCS HTTP client")
}

/// Parses a `Retry-After` header value given in delta-seconds. Missing or unparsable values
/// (including the HTTP-date form) fall back to [`DEFAULT_RATE_LIMIT_RETRY_AFTER`]; the result is
/// capped at [`MAX_RATE_LIMIT_RETRY_AFTER`].
fn parse_retry_after(value: Option<&str>) -> Duration {
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_RATE_LIMIT_RETRY_AFTER)
        .min(MAX_RATE_LIMIT_RETRY_AFTER)
}

/// Sends a request to Intel PCS and returns the response if it succeeded. Error responses are
/// returned as [`PcsRateLimited`] or [`PcsApiError`].
pub(super) async fn send_pcs_request(
    request: reqwest::RequestBuilder,
) -> Result<reqwest::Response> {
    let (http_client, request) = request.build_split();
    let request = request.context("Failed to build Intel PCS request")?;
    let method = request.method().clone();
    let url = request.url().clone();

    let response = http_client
        .execute(request)
        .await
        .with_context(|| format!("HTTP {method} to {url} failed"))?;

    if !response.status().is_success() {
        return Err(handle_pcs_api_error(response, url.as_str()).await);
    }
    Ok(response)
}

/// Handle Intel PCS API error response.
async fn handle_pcs_api_error(response: reqwest::Response, url: &str) -> anyhow::Error {
    let status = response.status();

    let rate_limited = (status == reqwest::StatusCode::TOO_MANY_REQUESTS).then(|| PcsRateLimited {
        retry_after: parse_retry_after(
            response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        ),
    });
    // Extract Intel PCS API error headers (v4 documentation) before consuming response
    let error_code = response
        .headers()
        .get("Error-Code")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("N/A")
        .to_string();

    let error_message = response
        .headers()
        .get("Error-Message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("N/A")
        .to_string();

    let request_id = response
        .headers()
        .get("Request-ID")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("N/A")
        .to_string();

    let error_body = response
        .text()
        .await
        .unwrap_or_else(|_| "Unable to read error response".to_string());

    error!(
        url = %url,
        status = %status,
        error_code = %error_code,
        error_message = %error_message,
        request_id = %request_id,
        error_body = %error_body,
        "Intel PCS API Error"
    );

    if let Some(rate_limited) = rate_limited {
        return anyhow::Error::new(rate_limited);
    }

    anyhow::Error::new(PcsApiError {
        status,
        error_code,
        error_message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcs_pause() {
        let now = Instant::now();
        let mut pause = PcsPause::default();
        assert_eq!(pause.remaining(now), None);

        pause.pause(now, Duration::from_secs(30));
        assert_eq!(pause.remaining(now), Some(Duration::from_secs(30)));
        assert_eq!(pause.remaining(now + Duration::from_secs(30)), None);

        // A shorter pause doesn't shorten the current one, a longer one extends it
        pause.pause(now, Duration::from_secs(10));
        assert_eq!(pause.remaining(now), Some(Duration::from_secs(30)));
        pause.pause(now, Duration::from_secs(60));
        assert_eq!(pause.remaining(now), Some(Duration::from_secs(60)));
    }

    #[test]
    fn retry_after_parsing() {
        assert_eq!(parse_retry_after(Some("30")), Duration::from_secs(30));
        assert_eq!(parse_retry_after(Some(" 0 ")), Duration::ZERO);
        assert_eq!(parse_retry_after(None), DEFAULT_RATE_LIMIT_RETRY_AFTER);
        assert_eq!(
            parse_retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")),
            DEFAULT_RATE_LIMIT_RETRY_AFTER
        );
        assert_eq!(
            parse_retry_after(Some("-5")),
            DEFAULT_RATE_LIMIT_RETRY_AFTER
        );
        assert_eq!(
            parse_retry_after(Some("99999999999")),
            MAX_RATE_LIMIT_RETRY_AFTER
        );
    }
}
