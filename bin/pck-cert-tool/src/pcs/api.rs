// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! Typed Intel PCS endpoint calls. Responses are returned unverified; see [`super::verify`].

use super::client::{PCS_BASE_URL, handle_pcs_api_error};
use super::verify::validate_fmspc;
use anyhow::{Context, Result};
use serde::Serialize;
use tracing::{info, instrument};

/// Intel PCS API endpoint for PCK certificates with CPU SVN.
const INTEL_PCS_PCKCERTS_ENDPOINT: &str = "pckcerts/config";

/// Intel PCS API endpoint for TCB info (requires fmspc parameter).
const INTEL_PCS_TCB_ENDPOINT: &str = "tcb";

/// Intel PCS API endpoint for the Platform Composition Manifest (POST platformManifest).
const INTEL_PCS_PCM_ENDPOINT: &str = "pcm";

/// Request body for Intel PCS API PCK certificates config endpoint.
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PckCertsRequest {
    pub platform_manifest: String,
    #[serde(rename = "pceid")]
    pub pce_id: String,
    #[serde(rename = "cpusvn")]
    pub cpu_svn: String,
}

/// Successful response from the PCK certificates endpoint.
#[derive(Debug)]
pub struct PckCertsResponse {
    /// Value of the `SGX-FMSPC` response header.
    pub fmspc: String,
    /// Value of the `SGX-PCK-Certificate-Issuer-Chain` response header
    /// (URL-encoded PEM chain).
    pub cert_chain: String,
    /// Raw JSON body (array of PCK certificate entries).
    pub pck_certs_json: String,
}

/// Successful response from the TCB info endpoint.
#[derive(Debug)]
pub struct TcbInfoResponse {
    /// Raw JSON body returned by the API.
    pub body: String,
    /// Value of the `TCB-Info-Issuer-Chain` response header
    /// (URL-encoded PEM chain: TCB Signing cert + Root CA).
    pub issuer_chain: String,
}

/// Fetch PCK Certificates.
#[instrument(skip(http_client, api_key, request_body))]
pub(super) async fn fetch_pck_certs(
    http_client: &reqwest::Client,
    api_key: Option<&str>,
    request_body: &PckCertsRequest,
) -> Result<PckCertsResponse> {
    // Make POST request to Intel PCS API
    let url = PCS_BASE_URL
        .join(INTEL_PCS_PCKCERTS_ENDPOINT)
        .context("Failed to construct PCK certs URL")?;

    let mut request = http_client.post(url.as_str()).json(request_body);
    if let Some(key) = api_key {
        request = request.header("Ocp-Apim-Subscription-Key", key);
    }

    let response = request
        .send()
        .await
        .with_context(|| format!("HTTP POST to {url} failed"))?;

    // Check response status
    if !response.status().is_success() {
        return Err(handle_pcs_api_error(response, url.as_str()).await);
    }

    // Extract SGX-FMSPC and PCK certificate issuer chain headers
    let fmspc = response
        .headers()
        .get("SGX-FMSPC")
        .and_then(|v| v.to_str().ok())
        .context("Missing SGX-FMSPC header in response")?
        .to_string();
    validate_fmspc(&fmspc)?;

    let cert_chain = response
        .headers()
        .get("SGX-PCK-Certificate-Issuer-Chain")
        .and_then(|v| v.to_str().ok())
        .context("Missing SGX-PCK-Certificate-Issuer-Chain header")?
        .to_string();

    info!(fmspc = %fmspc, "Received PCK certificates");

    // Get PCK certificates JSON array from response body
    let pck_certs_json = response
        .text()
        .await
        .context("Failed to read PCK certs response body")?;

    Ok(PckCertsResponse {
        fmspc,
        cert_chain,
        pck_certs_json,
    })
}

/// Successful response from the Platform Composition Manifest (PCM) endpoint.
pub struct PcmResponse {
    /// Raw JSON body: the full signed PCM (`platformComposition`, `signature`,
    /// `issuerCertificateChain`).
    pub body: String,
    /// Value of the `PCM-Issuer-Chain` response header (URL-encoded PEM chain:
    /// PCM Signing cert + Root CA).
    pub issuer_chain: String,
}

/// Fetch the Platform Composition Manifest (PCM) for a multi-package platform.
///
/// Posts the platform manifest to Intel PCS and returns the full signed PCM JSON together with
/// the `PCM-Issuer-Chain` header needed to verify it.
#[instrument(skip(http_client, api_key, platform_manifest))]
pub async fn fetch_pcm(
    http_client: &reqwest::Client,
    api_key: Option<&str>,
    platform_manifest: &str,
) -> Result<PcmResponse> {
    let url = PCS_BASE_URL
        .join(INTEL_PCS_PCM_ENDPOINT)
        .context("Failed to construct PCM URL")?;

    let body = serde_json::json!({ "platformManifest": platform_manifest });
    let mut request = http_client.post(url.as_str()).json(&body);
    if let Some(key) = api_key {
        request = request.header("Ocp-Apim-Subscription-Key", key);
    }

    let response = request
        .send()
        .await
        .with_context(|| format!("HTTP POST to {url} failed"))?;

    if !response.status().is_success() {
        return Err(handle_pcs_api_error(response, url.as_str()).await);
    }

    let issuer_chain = response
        .headers()
        .get("PCM-Issuer-Chain")
        .and_then(|v| v.to_str().ok())
        .context("Missing PCM-Issuer-Chain header in PCM response")?
        .to_string();

    let body = response
        .text()
        .await
        .context("Failed to read PCM response body")?;

    info!("Received Platform Composition Manifest");

    Ok(PcmResponse { body, issuer_chain })
}

/// Fetch SGX TCB Info using the FMSPC.
#[instrument(skip(http_client), fields(fmspc = %fmspc))]
pub(super) async fn fetch_tcb_info(
    http_client: &reqwest::Client,
    fmspc: &str,
) -> Result<TcbInfoResponse> {
    validate_fmspc(fmspc)?;
    info!(fmspc = %fmspc, "Fetching SGX TCB Info");
    let mut tcb_url = PCS_BASE_URL
        .join(INTEL_PCS_TCB_ENDPOINT)
        .context("Failed to construct TCB URL")?;

    // Build query string with proper URL encoding
    tcb_url.set_query(Some(&format!(
        "fmspc={}&update=early",
        urlencoding::encode(fmspc)
    )));

    let response = http_client
        .get(tcb_url.as_str())
        .send()
        .await
        .with_context(|| format!("HTTP GET to {tcb_url} failed"))?;

    // Check TCB response status
    if !response.status().is_success() {
        return Err(handle_pcs_api_error(response, tcb_url.as_str()).await);
    }

    let issuer_chain = response
        .headers()
        .get("TCB-Info-Issuer-Chain")
        .and_then(|v| v.to_str().ok())
        .context("Missing TCB-Info-Issuer-Chain header in TCB info response")?
        .to_string();

    let body = response
        .text()
        .await
        .context("Failed to read TCB info response body")?;

    info!("Received SGX TCB Info");

    Ok(TcbInfoResponse { body, issuer_chain })
}
