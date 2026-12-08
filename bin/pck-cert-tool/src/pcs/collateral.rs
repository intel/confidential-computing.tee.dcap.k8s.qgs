// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! Fetches the public Intel PCS collateral.

use super::SignedPcsResponse;
use super::api::{
    ENCLAVE_IDENTITY_ISSUER_CHAIN, PCK_CERTIFICATE_ISSUER_CHAIN, TCB_INFO_ISSUER_CHAIN,
    fetch_fmspcs, fetch_pck_crl, fetch_root_crl, fetch_tdqe_identity, fetch_tdx_tcb_info,
};
use super::client::build_pcs_http_client;
use super::verify::{
    decode_and_validate_issuer_chain, validate_fmspc, verified_identity_value, verify_crl,
    verify_tcb_info,
};
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use tracing::{info, instrument};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::parse_x509_certificate;

const TCB_UPDATE_TYPES: &[(&str, &str)] = &[("standard", ""), ("early", "_early")];

const NON_TDX_FMSPCS: &[&str] = &[
    "00606A000000",
    "30606A000000",
    "00606C040000",
    "00806F000000",
    "20606C040000",
    "90806F000000",
    "30806F040000",
    "20806F040000",
    "E0806F000000",
    "F0806F000000",
];

pub fn parse_fmspc(value: &str) -> std::result::Result<String, String> {
    validate_fmspc(value).map_err(|error| format!("invalid FMSPC {value:?}: {error}"))?;
    Ok(value.to_ascii_uppercase())
}

#[derive(Debug, Deserialize)]
struct FmspcResponse {
    fmspc: String,
}

fn parse_fmspcs_response(body: &str) -> Result<Vec<String>> {
    let fmspcs = serde_json::from_str::<Vec<FmspcResponse>>(body)
        .context("PCS returned an invalid FMSPC list")?
        .into_iter()
        .map(|entry| entry.fmspc)
        .filter(|fmspc| !NON_TDX_FMSPCS.contains(&fmspc.as_str()))
        .map(|fmspc| {
            parse_fmspc(&fmspc).map_err(|error| anyhow!("PCS returned an invalid FMSPC: {error}"))
        })
        .collect::<Result<Vec<_>>>()?;
    if fmspcs.is_empty() {
        bail!("PCS returned an empty FMSPC list for platform=all");
    }
    Ok(fmspcs)
}

fn root_crl_url(root_der: &[u8]) -> Result<String> {
    let (_, root) = parse_x509_certificate(root_der)
        .map_err(|error| anyhow!("failed to parse Intel SGX Root CA certificate: {error}"))?;

    for extension in root.extensions() {
        if let ParsedExtension::CRLDistributionPoints(points) = extension.parsed_extension() {
            for point in points.iter() {
                if let Some(DistributionPointName::FullName(names)) = &point.distribution_point {
                    for name in names {
                        if let GeneralName::URI(uri) = name {
                            return Ok((*uri).to_owned());
                        }
                    }
                }
            }
        }
    }

    bail!("Intel SGX Root CA certificate has no CRL distribution point URI")
}

fn ensure_consistent_chain(
    current: &mut Option<String>,
    new_chain: &str,
    name: &str,
) -> Result<()> {
    if current
        .as_ref()
        .is_some_and(|existing| existing != new_chain)
    {
        bail!("PCS returned inconsistent {name} issuer chains");
    }
    current.get_or_insert_with(|| new_chain.to_owned());
    Ok(())
}

fn verified_tcb_info_value(
    response: &SignedPcsResponse,
    pck_issuer_chain: &str,
    fmspc: &str,
) -> Result<Value> {
    verify_tcb_info(
        &response.body,
        &response.issuer_chain,
        pck_issuer_chain,
        fmspc,
    )?;
    let value = serde_json::from_str::<Value>(&response.body)?;
    let serialized = serde_json::to_string(&value)?;
    verify_tcb_info(&serialized, &response.issuer_chain, pck_issuer_chain, fmspc)
        .context("serialized TCB Info no longer matches its PCS signature")?;
    Ok(value)
}

fn initial_output() -> Value {
    json!({
        "platforms": [],
        "collaterals": {
            "pck_certs": [],
            "tcbinfos": [],
            "pckcacrl": {},
            "tdqeidentity": "",
            "certificates": {
                PCK_CERTIFICATE_ISSUER_CHAIN: {},
                TCB_INFO_ISSUER_CHAIN: "",
                ENCLAVE_IDENTITY_ISSUER_CHAIN: "",
            },
            "rootcacrl": "",
        }
    })
}

#[instrument(skip(fmspcs, output_file))]
pub async fn fetch_collateral(fmspcs: Vec<String>, output_file: PathBuf) -> Result<()> {
    let http_client = build_pcs_http_client()?;
    let mut output = initial_output();
    let fmspcs = if fmspcs.is_empty() {
        let body = fetch_fmspcs(&http_client).await?;
        parse_fmspcs_response(&body).context("failed to parse FMSPCs returned by Intel PCS")?
    } else {
        fmspcs
    };

    info!("Fetching Intel PCS platform CRLs");
    let platform_crl = fetch_pck_crl(&http_client, "platform").await?;
    let (platform_root_der, platform_ca_der) =
        decode_and_validate_issuer_chain(&platform_crl.issuer_chain)
            .context("invalid platform PCK CRL issuer chain")?;
    verify_crl(&platform_crl.body, &platform_ca_der, "platform PCK CRL")?;

    let root_crl_cdp = root_crl_url(&platform_root_der)?;
    let root_crl = fetch_root_crl(&http_client, &root_crl_cdp).await?;
    verify_crl(&root_crl, &platform_root_der, "root CA CRL")?;

    let mut tcbinfos = Vec::new();
    let mut tcb_issuer_chain = None;
    for fmspc in BTreeSet::from_iter(fmspcs) {
        info!(%fmspc, "Fetching Intel TDX TCB info");

        let mut tcbinfo = Map::new();
        tcbinfo.insert("fmspc".into(), Value::String(fmspc.clone()));
        for (update, key_suffix) in TCB_UPDATE_TYPES {
            let tdx_tcb = fetch_tdx_tcb_info(&http_client, &fmspc, update).await?;
            let tdx_tcb_value =
                verified_tcb_info_value(&tdx_tcb, &platform_crl.issuer_chain, &fmspc)?;
            ensure_consistent_chain(&mut tcb_issuer_chain, &tdx_tcb.issuer_chain, "TCB Info")?;
            tcbinfo.insert(format!("tdx_tcbinfo{key_suffix}"), tdx_tcb_value);
        }
        if tcbinfo.len() > 1 {
            tcbinfos.push(Value::Object(tcbinfo));
        }
    }

    let mut enclave_issuer_chain = None;
    for (update, key_suffix) in TCB_UPDATE_TYPES {
        info!(update, "Fetching Intel TDQE identity");
        let identity = fetch_tdqe_identity(&http_client, update).await?;
        let identity_value = verified_identity_value(&identity, &platform_crl.issuer_chain)?;
        ensure_consistent_chain(
            &mut enclave_issuer_chain,
            &identity.issuer_chain,
            "enclave identity",
        )?;
        output["collaterals"][format!("tdqeidentity{key_suffix}")] = identity_value;
    }

    let mut pck_chains = Map::new();
    pck_chains.insert("PLATFORM".into(), Value::String(platform_crl.issuer_chain));

    output["collaterals"]["tcbinfos"] = Value::Array(tcbinfos);
    output["collaterals"]["pckcacrl"] = json!({
        "platformCrl": hex::encode(&platform_crl.body),
    });
    output["collaterals"]["certificates"][PCK_CERTIFICATE_ISSUER_CHAIN] = Value::Object(pck_chains);
    output["collaterals"]["certificates"][TCB_INFO_ISSUER_CHAIN] =
        Value::String(tcb_issuer_chain.context("missing TCB Info issuer chain")?);
    output["collaterals"]["certificates"][ENCLAVE_IDENTITY_ISSUER_CHAIN] =
        Value::String(enclave_issuer_chain.context("missing enclave identity issuer chain")?);
    output["collaterals"]["rootcacrl_cdp"] = Value::String(root_crl_cdp);
    output["collaterals"]["rootcacrl"] = Value::String(hex::encode(&root_crl));

    let encoded = serde_json::to_string(&output).context("failed to serialize collateral JSON")?;
    fs::write(&output_file, encoded)
        .with_context(|| format!("failed to write collateral file {}", output_file.display()))?;
    info!(path = %output_file.display(), "PCS collateral written successfully");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_normalizes_fmspc() {
        assert_eq!(parse_fmspc("00906ed50000"), Ok("00906ED50000".into()));
        assert!(parse_fmspc("00906ED5000").is_err());
        assert!(parse_fmspc("00906ED5000Z").is_err());
    }

    #[test]
    fn preserves_signed_tcb_info_member_order() {
        let body = r#"{"tcbInfo":{"id":"SGX","version":3,"issueDate":"2026-11-19T13:35:38Z","nextUpdate":"2026-12-19T13:35:38Z","fmspc":"f0806f000000","pceId":"0000","tcbType":0},"signature":"0123456789abcdef"}"#;
        let parsed: Value = serde_json::from_str(body).unwrap();

        assert_eq!(serde_json::to_string(&parsed).unwrap(), body);
    }
}
