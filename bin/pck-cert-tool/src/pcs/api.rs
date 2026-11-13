// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! Typed Intel PCS endpoint calls. Responses are returned unverified; see [`super::verify`].

use super::client::{PCS_BASE_SGX_URL, PCS_BASE_TDX_URL, send_pcs_request};
use super::verify::validate_fmspc;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{info, instrument};
use url::Url;

/// Intel PCS API endpoint for PCK certificates with CPU SVN.
const INTEL_PCS_PCKCERTS_ENDPOINT: &str = "pckcerts/config";

/// Intel PCS API endpoint for TCB info (requires fmspc parameter).
const INTEL_PCS_TCB_ENDPOINT: &str = "tcb";

/// Intel PCS API endpoint for the Platform Composition Manifest (POST platformManifest).
const INTEL_PCS_PCM_ENDPOINT: &str = "pcm";

/// Response header with the platform FMSPC.
const SGX_FMSPC: &str = "SGX-FMSPC";

/// Response header with the PCK certificate issuer chain.
pub(super) const PCK_CERTIFICATE_ISSUER_CHAIN: &str = "SGX-PCK-Certificate-Issuer-Chain";

/// Response header with the TCB Info issuer chain.
pub(super) const TCB_INFO_ISSUER_CHAIN: &str = "TCB-Info-Issuer-Chain";

/// Response header with the PCM issuer chain.
const PCM_ISSUER_CHAIN: &str = "PCM-Issuer-Chain";

/// Request header with the Intel PCS API key.
const SUBSCRIPTION_KEY: &str = "Ocp-Apim-Subscription-Key";

const PCK_CRL_ISSUER_CHAIN: &str = "SGX-PCK-CRL-Issuer-Chain";
pub(super) const ENCLAVE_IDENTITY_ISSUER_CHAIN: &str = "SGX-Enclave-Identity-Issuer-Chain";

/// E5 - multi-socket server platforms supporting DCAP attestation (examples include but may not be limited to: Intel® Xeon® D and Intel® Xeon® Scalable)
const FMSPC_PLATFORM_TYPE: &str = "E5";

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
pub(super) struct PckCertsResponse {
    /// Value of the `SGX-FMSPC` response header.
    pub(super) fmspc: String,
    /// Value of the `SGX-PCK-Certificate-Issuer-Chain` response header
    /// (URL-encoded PEM chain).
    pub(super) cert_chain: String,
    /// Raw JSON body (array of PCK certificate entries).
    pub(super) pck_certs_json: String,
}

/// Signed collateral returned by Intel PCS, such as TCB Info or a Platform Composition Manifest.
#[derive(Debug)]
pub(crate) struct SignedPcsResponse {
    /// Raw JSON body, kept verbatim since its signature covers the exact bytes.
    pub(crate) body: String,
    /// Issuer chain response header (URL-encoded PEM chain: signing cert + Root CA).
    pub(crate) issuer_chain: String,
}

#[derive(Debug)]
pub(super) struct PckCrlResponse {
    pub(super) body: Vec<u8>,
    pub(super) issuer_chain: String,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(super) struct SignedEnclaveIdentity<'a> {
    #[serde(borrow)]
    pub(super) enclave_identity: &'a serde_json::value::RawValue,
    pub(super) signature: &'a str,
}

/// Returns the value of a required Intel PCS response header.
fn required_header(response: &reqwest::Response, name: &str) -> Result<String> {
    response
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .with_context(|| format!("Missing {name} header in Intel PCS response"))
}

/// Sends a request for signed collateral (`what` names it in errors) and returns the body
/// together with the `issuer_chain_header` value.
async fn fetch_signed(
    request: reqwest::RequestBuilder,
    issuer_chain_header: &str,
    what: &str,
) -> Result<SignedPcsResponse> {
    let response = send_pcs_request(request).await?;
    let issuer_chain = required_header(&response, issuer_chain_header)?;
    let body = response
        .text()
        .await
        .with_context(|| format!("Failed to read {what} response body"))?;
    Ok(SignedPcsResponse { body, issuer_chain })
}

/// Fetch PCK Certificates.
#[instrument(skip(http_client, api_key, request_body))]
pub(super) async fn fetch_pck_certs(
    http_client: &reqwest::Client,
    api_key: Option<&str>,
    request_body: &PckCertsRequest,
) -> Result<PckCertsResponse> {
    // Make POST request to Intel PCS API
    let url = PCS_BASE_SGX_URL
        .join(INTEL_PCS_PCKCERTS_ENDPOINT)
        .context("Failed to construct PCK certs URL")?;

    let mut request = http_client.post(url.as_str()).json(request_body);
    if let Some(key) = api_key {
        request = request.header(SUBSCRIPTION_KEY, key);
    }

    let response = send_pcs_request(request).await?;

    let fmspc = required_header(&response, SGX_FMSPC)?;
    validate_fmspc(&fmspc)?;
    let cert_chain = required_header(&response, PCK_CERTIFICATE_ISSUER_CHAIN)?;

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

/// Fetch the Platform Composition Manifest (PCM) for a multi-package platform.
///
/// Posts the platform manifest to Intel PCS and returns the full signed PCM JSON together with
/// the `PCM-Issuer-Chain` header needed to verify it.
#[instrument(skip(http_client, api_key, platform_manifest))]
pub(crate) async fn fetch_pcm(
    http_client: &reqwest::Client,
    api_key: Option<&str>,
    platform_manifest: &str,
) -> Result<SignedPcsResponse> {
    let url = PCS_BASE_SGX_URL
        .join(INTEL_PCS_PCM_ENDPOINT)
        .context("Failed to construct PCM URL")?;

    let body = serde_json::json!({ "platformManifest": platform_manifest });
    let mut request = http_client.post(url.as_str()).json(&body);
    if let Some(key) = api_key {
        request = request.header(SUBSCRIPTION_KEY, key);
    }

    let pcm = fetch_signed(request, PCM_ISSUER_CHAIN, "PCM").await?;
    info!("Received Platform Composition Manifest");
    Ok(pcm)
}

/// Fetch SGX TCB Info using the FMSPC.
#[instrument(skip(http_client), fields(fmspc = %fmspc))]
pub(super) async fn fetch_tcb_info(
    http_client: &reqwest::Client,
    fmspc: &str,
) -> Result<SignedPcsResponse> {
    validate_fmspc(fmspc)?;
    info!(fmspc = %fmspc, "Fetching SGX TCB Info");
    let mut tcb_url = PCS_BASE_SGX_URL
        .join(INTEL_PCS_TCB_ENDPOINT)
        .context("Failed to construct TCB URL")?;

    // Build query string with proper URL encoding
    tcb_url.set_query(Some(&format!(
        "fmspc={}&update=early",
        urlencoding::encode(fmspc)
    )));

    let tcb_info = fetch_signed(
        http_client.get(tcb_url.as_str()),
        TCB_INFO_ISSUER_CHAIN,
        "TCB info",
    )
    .await?;
    info!("Received SGX TCB Info");
    Ok(tcb_info)
}

#[instrument(skip(http_client))]
pub(super) async fn fetch_pck_crl(
    http_client: &reqwest::Client,
    ca: &str,
) -> Result<PckCrlResponse> {
    let mut url = PCS_BASE_SGX_URL.join("pckcrl")?;
    url.query_pairs_mut()
        .append_pair("ca", ca)
        .append_pair("encoding", "der");
    let response = send_pcs_request(http_client.get(url)).await?;
    let issuer_chain = required_header(&response, PCK_CRL_ISSUER_CHAIN)?;
    let body = response
        .bytes()
        .await
        .context("Failed to read PCK CRL response body")?
        .to_vec();
    Ok(PckCrlResponse { body, issuer_chain })
}

#[instrument(skip(http_client))]
async fn fetch_signed_json(
    http_client: &reqwest::Client,
    url: &Url,
    issuer_chain_header: &str,
) -> Result<SignedPcsResponse> {
    let response = send_pcs_request(http_client.get(url.clone())).await?;
    let issuer_chain = required_header(&response, issuer_chain_header)?;
    let body = response.text().await?;
    serde_json::from_str::<Value>(&body).context("PCS returned invalid collateral JSON")?;
    Ok(SignedPcsResponse { body, issuer_chain })
}

#[instrument(skip(http_client))]
pub(super) async fn fetch_fmspcs(http_client: &reqwest::Client) -> Result<String> {
    info!(platform = FMSPC_PLATFORM_TYPE, "Fetching Intel PCS FMSPCs");
    let mut url = PCS_BASE_SGX_URL.join("fmspcs")?;
    url.query_pairs_mut()
        .append_pair("platform", FMSPC_PLATFORM_TYPE);
    send_pcs_request(http_client.get(url))
        .await?
        .text()
        .await
        .context("Failed to read FMSPC response body")
}

#[instrument(skip(http_client), fields(fmspc = %fmspc, update))]
pub(super) async fn fetch_tdx_tcb_info(
    http_client: &reqwest::Client,
    fmspc: &str,
    update: &str,
) -> Result<SignedPcsResponse> {
    validate_fmspc(fmspc)?;
    let mut url = PCS_BASE_TDX_URL.join(INTEL_PCS_TCB_ENDPOINT)?;
    url.query_pairs_mut()
        .append_pair("fmspc", fmspc)
        .append_pair("update", update);
    fetch_signed_json(http_client, &url, TCB_INFO_ISSUER_CHAIN).await
}

#[instrument(skip(http_client), fields(update))]
pub(super) async fn fetch_tdqe_identity(
    http_client: &reqwest::Client,
    update: &str,
) -> Result<SignedPcsResponse> {
    let mut url = PCS_BASE_TDX_URL.join("qe/identity")?;
    url.query_pairs_mut().append_pair("update", update);
    fetch_signed_json(http_client, &url, ENCLAVE_IDENTITY_ISSUER_CHAIN).await
}

#[instrument(skip(http_client))]
pub(super) async fn fetch_root_crl(
    http_client: &reqwest::Client,
    distribution_point: &str,
) -> Result<Vec<u8>> {
    let url = Url::parse(distribution_point).context("Invalid root CA CRL URL")?;
    Ok(send_pcs_request(http_client.get(url))
        .await?
        .bytes()
        .await?
        .to_vec())
}
