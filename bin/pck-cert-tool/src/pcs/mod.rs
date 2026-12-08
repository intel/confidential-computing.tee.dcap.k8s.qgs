// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! Intel PCS (Platform Certification Service): HTTP transport (`client`), endpoint calls (`api`)
//! and response verification (`verify`).
//!
//! This module has no Kubernetes dependencies and no dependencies on other modules of this
//! crate; callers decide how PCS data is stored and how rate limiting is scheduled.

mod api;
mod client;
mod collateral;
mod verify;

use anyhow::Result;
pub use api::PckCertsRequest;
pub(crate) use api::{SignedPcsResponse, fetch_pcm};
pub use client::{PcsApiError, PcsPause, PcsRateLimited, build_pcs_http_client};
pub use collateral::{fetch_collateral, parse_fmspc};
use tracing::debug;
pub use verify::is_fixed_len_hex;
pub(crate) use verify::verify_pcm;

/// Verified PCK certificates and TCB Info for one platform.
#[derive(Debug)]
pub(crate) struct VerifiedPckCollateral {
    pub(crate) fmspc: String,
    /// PCK certificate issuer chain (URL-encoded PEM), the trust anchor for verifying other PCS
    /// collateral.
    pub(crate) pck_issuer_chain: String,
    /// PCK certificates JSON with unavailable entries removed (certificates kept URL-encoded).
    pub(crate) pck_certs_json: String,
    /// Signed TCB Info JSON for `fmspc`.
    pub(crate) tcb_info: String,
}

/// Fetches the PCK certificates and the matching TCB Info from Intel PCS and verifies them.
pub(crate) async fn fetch_verified_pck_collateral(
    http_client: &reqwest::Client,
    api_key: Option<&str>,
    request_body: &PckCertsRequest,
) -> Result<VerifiedPckCollateral> {
    let pck_response = api::fetch_pck_certs(http_client, api_key, request_body).await?;
    let fmspc = pck_response.fmspc;
    let cert_chain = pck_response.cert_chain;

    debug!("Filtering and verifying PCK certificates");
    let pck_certs_json =
        verify::filter_and_verify_pck_certs(&pck_response.pck_certs_json, &cert_chain)?;

    let tcb_info_response = api::fetch_tcb_info(http_client, &fmspc).await?;
    let tcb_info = tcb_info_response.body;

    debug!("Validating TCB Info");
    verify::validate_tcb_info(&tcb_info)?;
    debug!("TCB Info validation passed (tcbType=0)");

    debug!("Verifying TCB Info signature");
    verify::verify_tcb_info(
        &tcb_info,
        &tcb_info_response.issuer_chain,
        &cert_chain,
        &fmspc,
    )?;

    Ok(VerifiedPckCollateral {
        fmspc,
        pck_issuer_chain: cert_chain,
        pck_certs_json,
        tcb_info,
    })
}
