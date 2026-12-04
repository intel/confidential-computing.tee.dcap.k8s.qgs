// Copyright(c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! Validation and signature verification of Intel PCS responses.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, instrument};
use x509_parser::pem::Pem;
use x509_parser::prelude::{parse_x509_certificate, parse_x509_pem};
use x509_parser::x509::SubjectPublicKeyInfo;

/// FMSPC (Family-Model-Stepping-Platform-CustomSKU) length: 6 bytes as hex.
pub const FMSPC_HEX_LEN: usize = 12;

/// Returns true if `value` consists of exactly `N` ASCII hex digits.
pub fn is_fixed_len_hex<const N: usize>(value: &str) -> bool {
    value.len() == N && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates an FMSPC value before it's used in the TCB Info query and as a label value.
pub(super) fn validate_fmspc(fmspc: &str) -> Result<()> {
    anyhow::ensure!(
        is_fixed_len_hex::<FMSPC_HEX_LEN>(fmspc),
        "Invalid SGX-FMSPC: expected a {FMSPC_HEX_LEN}-character hex string, got {} bytes",
        fmspc.len()
    );
    Ok(())
}

/// TCB Info structure for validation (partial - only fields we need)
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct TcbInfoDocument {
    tcb_info: TcbInfo,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct TcbInfo {
    #[serde(default)]
    tcb_type: u32,
    #[serde(default)]
    fmspc: String,
}

/// Signed TCB Info document as returned by Intel PCS. `tcb_info` keeps the raw JSON text,
/// since the signature covers those exact bytes.
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct SignedTcbInfo<'a> {
    #[serde(borrow)]
    tcb_info: &'a serde_json::value::RawValue,
    signature: &'a str,
}

/// Length of an ECDSA P-256 signature in the fixed r||s encoding.
const ECDSA_P256_SIGNATURE_LEN: usize = 64;

/// Length of an ECDSA P-384 signature in the fixed r||s encoding.
const ECDSA_P384_SIGNATURE_LEN: usize = 96;

/// PCK Certificate entry from Intel PCS API response
#[derive(Deserialize, Serialize, Debug, Clone)]
struct PckCertEntry {
    tcb: serde_json::Value,
    tcbm: String,
    cert: String,
}

/// Verify a PCK certificate against the SGX Intermediate CA's public key
fn verify_certificate(cert_pem: &str, issuer_spki: &SubjectPublicKeyInfo<'_>) -> Result<bool> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|e| anyhow!("Failed to parse PCK certificate PEM: {e}"))?;
    let (_, cert) = parse_x509_certificate(&pem.contents)
        .map_err(|e| anyhow!("Failed to parse PCK certificate: {e}"))?;
    Ok(cert.verify_signature(Some(issuer_spki)).is_ok())
}

/// Decodes a URL-encoded PEM issuer chain as returned in Intel PCS response headers and
/// validates its structure: exactly two certificates, one self-signed Root CA and one
/// certificate signed by it. Returns `(root_der, issuer_der)`.
fn decode_and_validate_issuer_chain(chain: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let decoded_chain = urlencoding::decode(chain).context("Failed to decode certificate chain")?;

    let mut chain_der: Vec<Vec<u8>> = Pem::iter_from_buffer(decoded_chain.as_bytes())
        .map(|r| {
            r.map(|pem| pem.contents)
                .context("Failed to parse PEM block in chain")
        })
        .collect::<Result<_>>()?;

    if chain_der.len() != 2 {
        bail!(
            "Invalid certificate chain: expected 2 certificates (Root CA + issuing CA), got {}",
            chain_der.len()
        );
    }

    // Root CA is self-signed (verifies against its own key)
    let (root_idx, issuer_idx) = {
        let (_, cert0) = parse_x509_certificate(&chain_der[0])
            .map_err(|e| anyhow!("Failed to parse certificate [0]: {e}"))?;
        let (_, cert1) = parse_x509_certificate(&chain_der[1])
            .map_err(|e| anyhow!("Failed to parse certificate [1]: {e}"))?;

        let cert0_self_signed = cert0.verify_signature(None).is_ok();
        let cert1_self_signed = cert1.verify_signature(None).is_ok();

        let (root_idx, issuer_idx, root_cert, issuer_cert) = if cert0_self_signed
            && !cert1_self_signed
        {
            (0, 1, &cert0, &cert1)
        } else if cert1_self_signed && !cert0_self_signed {
            (1, 0, &cert1, &cert0)
        } else {
            bail!(
                "Certificate chain validation failed: cannot identify self-signed root certificate"
            );
        };

        issuer_cert
            .verify_signature(Some(&root_cert.tbs_certificate.subject_pki))
            .context("Certificate chain validation failed: issuing CA is not signed by Root CA")?;

        (root_idx, issuer_idx)
    };
    debug!(root_idx, issuer_idx, "Certificate chain validated");

    let issuer_der = chain_der.swap_remove(issuer_idx);
    let root_der = chain_der.swap_remove(0);
    Ok((root_der, issuer_der))
}

/// Decodes a hex string of exactly `2 * N` characters into `N` bytes.
fn decode_hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    anyhow::ensure!(
        s.len() == 2 * N && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected a {}-character hex string",
        2 * N
    );
    let mut bytes = [0u8; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(bytes)
}

/// Verifies a hex-encoded, fixed-length `r||s` ECDSA signature over `body` against an uncompressed
/// EC `signer_public_key`, using the given ring verification algorithm. `SIG_LEN` is the expected
/// signature length in bytes (64 for P-256, 96 for P-384) and `collateral` names the signed object
/// for error messages. Intel's PCS collateral differs in curve: TCB Info/PCK use P-256/SHA-256
/// while the PCM uses P-384/SHA-384.
fn verify_fixed_ecdsa_signature<const SIG_LEN: usize>(
    algorithm: &'static dyn ring::signature::VerificationAlgorithm,
    signer_public_key: &[u8],
    body: &[u8],
    signature_hex: &str,
    collateral: &str,
) -> Result<()> {
    let signature = decode_hex::<SIG_LEN>(signature_hex)
        .with_context(|| format!("Invalid {collateral} signature encoding"))?;

    ring::signature::UnparsedPublicKey::new(algorithm, signer_public_key)
        .verify(body, &signature)
        .map_err(|_| anyhow!("{collateral} signature verification failed"))?;

    Ok(())
}

/// Filter out unavailable PCK certificates from an Intel PCS `/pckcerts` response and verify the
/// remaining ones against the issuer chain from the `SGX-PCK-Certificate-Issuer-Chain` header.
///
/// Returns the filtered certificates as JSON (certificates kept URL-encoded).
///
/// Note: the issuer chain is only checked for internal consistency (a self-signed Root CA that
/// signed the Intermediate CA, which signed every PCK certificate). The Root CA is not pinned to
/// the Intel SGX Root CA. This doesn't affect attestation integrity, since the PCK certificate
/// chain is embedded in quotes and verified against the Intel SGX Root CA during quote
/// verification, but a response with an unrelated chain is only detected at that point.
#[instrument(skip(pck_certs_json, cert_chain))]
pub(super) fn filter_and_verify_pck_certs(
    pck_certs_json: &str,
    cert_chain: &str,
) -> Result<String> {
    // Parse the JSON array
    let pck_certs: Vec<PckCertEntry> =
        serde_json::from_str(pck_certs_json).context("Failed to parse PCK certificates JSON")?;

    debug!(total = pck_certs.len(), "Total PCK certificates received");

    // Validate the PCK issuer chain (Root CA -> Intermediate CA)
    let (_, intermediate_der) = decode_and_validate_issuer_chain(cert_chain)
        .context("Invalid PCK certificate issuer chain")?;
    let (_, intermediate_cert) = parse_x509_certificate(&intermediate_der)
        .map_err(|e| anyhow!("Failed to parse Intermediate CA certificate: {e}"))?;

    let intermediate_spki = &intermediate_cert.tbs_certificate.subject_pki;

    // Filter out "Not available" certificates and verify remaining ones
    let mut filtered_certs = Vec::new();
    let mut skipped_unavailable = 0;

    for (idx, entry) in pck_certs.into_iter().enumerate() {
        if entry.cert == "Not available" {
            skipped_unavailable += 1;
            continue;
        }

        // URL-decode the certificate for verification, but keep original format for storage
        let decoded_cert = urlencoding::decode(&entry.cert)
            .context(format!("Failed to URL-decode certificate at index {idx}"))?;

        // Verify the PCK certificate against the Intermediate CA
        // Fail immediately if verification fails
        match verify_certificate(&decoded_cert, intermediate_spki) {
            Ok(true) => {
                // Store the entry with the original URL-encoded certificate
                filtered_certs.push(entry);
            }
            Ok(false) => {
                bail!("Certificate at index {idx} failed signature verification");
            }
            Err(e) => {
                let preview = if entry.cert.chars().count() > 100 {
                    format!("{}...", entry.cert.chars().take(100).collect::<String>())
                } else {
                    entry.cert.clone()
                };
                bail!(
                    "Certificate at index {idx} verification error: {e}\nCert preview: {preview}"
                );
            }
        }
    }

    if filtered_certs.is_empty() {
        bail!("No valid PCK certificates found after filtering");
    }

    info!(
        valid = filtered_certs.len(),
        unavailable = skipped_unavailable,
        "Filtered PCK certificates"
    );

    // Serialize back to JSON
    let filtered_json = serde_json::to_string(&filtered_certs)
        .context("Failed to serialize filtered certificates")?;

    Ok(filtered_json)
}

/// Validate the TCB Info JSON returned by Intel PCS. Only standard SGX TCB Info (`tcbType` 0)
/// is supported.
pub(super) fn validate_tcb_info(tcb_info: &str) -> Result<()> {
    let parsed: TcbInfoDocument =
        serde_json::from_str(tcb_info).context("Failed to parse TCB Info JSON response")?;

    if parsed.tcb_info.tcb_type != 0 {
        bail!(
            "Invalid TCB Info: tcbType must be 0 (Standard SGX), got {}. \
             This tool only supports standard SGX TCB Info (tcbType=0).",
            parsed.tcb_info.tcb_type
        );
    }
    Ok(())
}

/// Verifies the ECDSA P-256/SHA-256 `signature` of a signed TCB Info JSON document
/// (`{"tcbInfo":{...},"signature":"<hex r||s>"}`) against the given uncompressed EC public key,
/// and checks that the signed `tcbInfo.fmspc` matches the requested FMSPC.
///
/// The signature covers the exact bytes of the `tcbInfo` object as returned by Intel PCS,
/// so the raw JSON text is verified rather than a re-serialization.
fn verify_tcb_info_signature(
    tcb_info_json: &str,
    signer_public_key: &[u8],
    expected_fmspc: &str,
) -> Result<()> {
    let signed: SignedTcbInfo<'_> =
        serde_json::from_str(tcb_info_json).context("Failed to parse signed TCB Info JSON")?;

    verify_fixed_ecdsa_signature::<ECDSA_P256_SIGNATURE_LEN>(
        &ring::signature::ECDSA_P256_SHA256_FIXED,
        signer_public_key,
        signed.tcb_info.get().as_bytes(),
        signed.signature,
        "TCB Info",
    )?;

    let tcb_info: TcbInfo = serde_json::from_str(signed.tcb_info.get())
        .context("Failed to parse signed tcbInfo object")?;
    if !tcb_info.fmspc.eq_ignore_ascii_case(expected_fmspc) {
        bail!(
            "TCB Info FMSPC mismatch: requested {expected_fmspc}, signed tcbInfo has {:?}",
            tcb_info.fmspc
        );
    }

    Ok(())
}

/// Verifies TCB Info returned by Intel PCS: the `TCB-Info-Issuer-Chain` must be a valid
/// Root CA -> TCB Signing chain rooted at the same Root CA as the PCK certificate issuer chain,
/// and the TCB Info signature must verify against the TCB Signing certificate.
pub(super) fn verify_tcb_info(
    tcb_info_json: &str,
    tcb_issuer_chain: &str,
    pck_issuer_chain: &str,
    expected_fmspc: &str,
) -> Result<()> {
    let (tcb_root_der, signer_der) = decode_and_validate_issuer_chain(tcb_issuer_chain)
        .context("Invalid TCB Info issuer chain")?;
    let (pck_root_der, _) = decode_and_validate_issuer_chain(pck_issuer_chain)
        .context("Invalid PCK certificate issuer chain")?;

    if tcb_root_der != pck_root_der {
        bail!("TCB Info issuer chain Root CA does not match the PCK certificate issuer Root CA");
    }

    let (_, signer_cert) = parse_x509_certificate(&signer_der)
        .map_err(|e| anyhow!("Failed to parse TCB Signing certificate: {e}"))?;

    verify_tcb_info_signature(
        tcb_info_json,
        &signer_cert.public_key().subject_public_key.data,
        expected_fmspc,
    )
}

/// Signed Platform Composition Manifest as returned by Intel PCS. `platform_composition` keeps the
/// raw JSON text so the exact signed bytes are available.
#[derive(Deserialize)]
struct SignedPcm<'a> {
    #[serde(borrow, rename = "platformComposition")]
    platform_composition: &'a serde_json::value::RawValue,
    signature: &'a str,
}

/// Verify the PCM signature over the `platformComposition` body against the PCM Signing Key.
///
/// The signature is ECDSA over P-384 with SHA-384 in the fixed r||s encoding, computed over the raw
/// `platformComposition` body bytes. PCS returns compact JSON (no insignificant whitespace), so the
/// raw body is signed verbatim, the same way TCB Info is verified.
fn verify_pcm_signature(pcm_json: &str, signer_public_key: &[u8]) -> Result<()> {
    let signed: SignedPcm<'_> =
        serde_json::from_str(pcm_json).context("Failed to parse signed PCM JSON")?;

    verify_fixed_ecdsa_signature::<ECDSA_P384_SIGNATURE_LEN>(
        &ring::signature::ECDSA_P384_SHA384_FIXED,
        signer_public_key,
        signed.platform_composition.get().as_bytes(),
        signed.signature,
        "PCM",
    )
}

/// Verifies a Platform Composition Manifest returned by Intel PCS: the `PCM-Issuer-Chain` must be a
/// valid Root CA -> PCM Signing chain rooted at the same Root CA as the PCK certificate issuer
/// chain, and the PCM signature must verify against the PCM Signing certificate.
pub fn verify_pcm(pcm_json: &str, pcm_issuer_chain: &str, pck_issuer_chain: &str) -> Result<()> {
    let (pcm_root_der, signer_der) =
        decode_and_validate_issuer_chain(pcm_issuer_chain).context("Invalid PCM issuer chain")?;
    let (pck_root_der, _) = decode_and_validate_issuer_chain(pck_issuer_chain)
        .context("Invalid PCK certificate issuer chain")?;

    if pcm_root_der != pck_root_der {
        bail!("PCM issuer chain Root CA does not match the PCK certificate issuer Root CA");
    }

    let (_, signer_cert) = parse_x509_certificate(&signer_der)
        .map_err(|e| anyhow!("Failed to parse PCM Signing certificate: {e}"))?;

    verify_pcm_signature(pcm_json, &signer_cert.public_key().subject_public_key.data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_pcm_exposes_raw_platform_composition() {
        // Shape taken from the Intel PCS "Retrieve PCM V4" example response.
        let body = r#"{"platformComposition":{"id":"PCM","version":1,"platformInstanceId":"ABCDEABCDEABCDEABCDE012345678912","deviceIds":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]},"signature":"35e8b7","issuerCertificateChain":["MIICpj","MIICez"]}"#;

        let signed: SignedPcm<'_> = serde_json::from_str(body).expect("example PCM should parse");
        assert_eq!(signed.signature, "35e8b7");
        // The raw platformComposition text is preserved verbatim for signature verification.
        assert!(
            signed
                .platform_composition
                .get()
                .starts_with(r#"{"id":"PCM""#)
        );
    }

    #[test]
    fn signed_pcm_rejects_response_without_platform_composition() {
        assert!(serde_json::from_str::<SignedPcm>(r#"{"signature":"00"}"#).is_err());
    }

    #[test]
    fn fmspc_validation() {
        assert!(validate_fmspc("00906ED50000").is_ok());
        assert!(validate_fmspc("00906ed50000").is_ok());
        for bad in [
            "",
            "00906ED5000",
            "00906ED500000",
            "00906ED5000G",
            "00906ED5&x=1",
        ] {
            assert!(validate_fmspc(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn test_validate_tcb_info() {
        assert!(validate_tcb_info(r#"{"tcbInfo":{"version":3,"tcbType":0}}"#).is_ok());
        assert!(validate_tcb_info(r#"{"tcbInfo":{"version":3}}"#).is_ok());
        assert!(validate_tcb_info(r#"{"tcbInfo":{"tcbType":1}}"#).is_err());
        assert!(validate_tcb_info(r#"{"tcbInfo":{"tcbType":-1}}"#).is_err());
        assert!(validate_tcb_info(r#"{"version":3}"#).is_err());
        assert!(validate_tcb_info("").is_err());
    }

    #[test]
    fn test_tcb_info_validation_success() {
        // Test valid TCB info with tcbType = 0
        let valid_tcb_json = r#"{
            "tcbInfo": {
                "version": 3,
                "issueDate": "2024-01-01T00:00:00Z",
                "nextUpdate": "2024-02-01T00:00:00Z",
                "fmspc": "00906ED50000",
                "pceId": "0000",
                "tcbType": 0,
                "tcbEvaluationDataNumber": 12
            }
        }"#;

        let result: Result<TcbInfoDocument, _> = serde_json::from_str(valid_tcb_json);
        assert!(result.is_ok());
        let tcb_info = result.unwrap();
        assert_eq!(tcb_info.tcb_info.tcb_type, 0);
    }

    #[test]
    fn test_tcb_info_validation_invalid_type() {
        // Test invalid TCB info with tcbType = 1
        let invalid_tcb_json = r#"{
            "tcbInfo": {
                "version": 3,
                "tcbType": 1
            }
        }"#;

        let result: Result<TcbInfoDocument, _> = serde_json::from_str(invalid_tcb_json);
        assert!(result.is_ok());
        let tcb_info = result.unwrap();
        assert_eq!(tcb_info.tcb_info.tcb_type, 1);
    }

    #[test]
    fn test_tcb_info_missing_type_defaults_to_zero() {
        // Test TCB info without tcbType field (should default to 0)
        let missing_type_json = r#"{
            "tcbInfo": {
                "version": 3
            }
        }"#;

        let result: Result<TcbInfoDocument, _> = serde_json::from_str(missing_type_json);
        assert!(result.is_ok());
        let tcb_info = result.unwrap();
        assert_eq!(tcb_info.tcb_info.tcb_type, 0);
    }

    #[test]
    fn test_pck_cert_filtering() {
        // Test PCK certificate filtering
        let pck_certs_json = r#"[
            {
                "tcb": {"sgxtcbcomponents": []},
                "tcbm": "0000",
                "cert": "-----BEGIN CERTIFICATE-----\nMIICert1\n-----END CERTIFICATE-----"
            },
            {
                "tcb": {"sgxtcbcomponents": []},
                "tcbm": "0001",
                "cert": "Not available"
            },
            {
                "tcb": {"sgxtcbcomponents": []},
                "tcbm": "0002",
                "cert": "-----BEGIN CERTIFICATE-----\nMIICert2\n-----END CERTIFICATE-----"
            }
        ]"#;

        let parsed: Result<Vec<PckCertEntry>, _> = serde_json::from_str(pck_certs_json);
        assert!(parsed.is_ok());
        let certs = parsed.unwrap();
        assert_eq!(certs.len(), 3);

        // Verify we can identify "Not available" certificates
        let available_count = certs.iter().filter(|c| c.cert != "Not available").count();
        assert_eq!(available_count, 2);
    }

    const REAL_TCB_INFO: &str = include_str!("../../testdata/tcb_info_00906ED50000.json");
    const REAL_TCB_CHAIN: &str = include_str!("../../testdata/tcb_info_issuer_chain.txt");
    const REAL_PCK_CHAIN: &str = include_str!("../../testdata/pck_issuer_chain.txt");
    const REAL_FMSPC: &str = "00906ED50000";

    #[test]
    fn test_verify_tcb_info_real_pcs_response() {
        verify_tcb_info(REAL_TCB_INFO, REAL_TCB_CHAIN, REAL_PCK_CHAIN, REAL_FMSPC)
            .expect("genuine TCB Info should verify");
        // FMSPC comparison is case-insensitive
        verify_tcb_info(
            REAL_TCB_INFO,
            REAL_TCB_CHAIN,
            REAL_PCK_CHAIN,
            &REAL_FMSPC.to_lowercase(),
        )
        .expect("genuine TCB Info should verify");
    }

    #[test]
    fn test_verify_tcb_info_rejects_tampered_body() {
        let tampered = REAL_TCB_INFO.replacen("\"tcbType\":0", "\"tcbType\":0 ", 1);
        assert_ne!(tampered, REAL_TCB_INFO);
        assert!(verify_tcb_info(&tampered, REAL_TCB_CHAIN, REAL_PCK_CHAIN, REAL_FMSPC).is_err());

        let tampered = REAL_TCB_INFO.replacen("\"OutOfDate\"", "\"UpToDate\"", 1);
        assert_ne!(tampered, REAL_TCB_INFO);
        assert!(verify_tcb_info(&tampered, REAL_TCB_CHAIN, REAL_PCK_CHAIN, REAL_FMSPC).is_err());
    }

    #[test]
    fn test_decode_hex() {
        assert_eq!(decode_hex::<2>("0aFf").unwrap(), [0x0a, 0xff]);
        for bad in ["0aF", "0aFf0", "0aFg", "+aFf", "0a\u{e9}"] {
            assert!(decode_hex::<2>(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn test_verify_tcb_info_rejects_tampered_signature() {
        let idx = REAL_TCB_INFO.find("\"signature\":\"").unwrap() + "\"signature\":\"".len();
        let mut tampered = REAL_TCB_INFO.to_string();
        let flipped = if &tampered[idx..idx + 1] == "0" {
            "1"
        } else {
            "0"
        };
        tampered.replace_range(idx..idx + 1, flipped);
        assert!(verify_tcb_info(&tampered, REAL_TCB_CHAIN, REAL_PCK_CHAIN, REAL_FMSPC).is_err());

        let unsigned = REAL_TCB_INFO.replacen("\"signature\":", "\"sig\":", 1);
        assert!(verify_tcb_info(&unsigned, REAL_TCB_CHAIN, REAL_PCK_CHAIN, REAL_FMSPC).is_err());
    }

    #[test]
    fn test_verify_tcb_info_rejects_fmspc_mismatch() {
        assert!(
            verify_tcb_info(
                REAL_TCB_INFO,
                REAL_TCB_CHAIN,
                REAL_PCK_CHAIN,
                "00606A000000"
            )
            .is_err()
        );
    }

    #[test]
    fn test_verify_tcb_info_rejects_wrong_signer() {
        // PCK Processor CA chain is a valid Intel chain, but not the TCB Signing key
        assert!(
            verify_tcb_info(REAL_TCB_INFO, REAL_PCK_CHAIN, REAL_PCK_CHAIN, REAL_FMSPC).is_err()
        );
    }

    #[test]
    fn test_verify_tcb_info_rejects_invalid_chains() {
        let root_only = {
            let decoded = urlencoding::decode(REAL_TCB_CHAIN).unwrap();
            let last = decoded.rfind("-----BEGIN CERTIFICATE-----").unwrap();
            urlencoding::encode(&decoded[last..]).into_owned()
        };
        assert!(verify_tcb_info(REAL_TCB_INFO, &root_only, REAL_PCK_CHAIN, REAL_FMSPC).is_err());
        assert!(verify_tcb_info(REAL_TCB_INFO, "", REAL_PCK_CHAIN, REAL_FMSPC).is_err());
        assert!(verify_tcb_info(REAL_TCB_INFO, REAL_TCB_CHAIN, "", REAL_FMSPC).is_err());
    }
}
