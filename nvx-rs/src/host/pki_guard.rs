//! PKI trust-store guard defending against the 2026-10-20 eMudhra Intermediate CA compromise.
//!
//! Eight eMudhra intermediate CA private keys (`EM [DV|OV|EV] TLS CA - G3[B|C]`) chaining to
//! `emSign Root TLS CA - G3`, `emSign ECC Root CA - G3`, and `AAA Certificate Services`
//! (`Comodo AAA Services root`) were compromised. Non-browser TLS clients inside hosts,
//! build containers, and microVM guests do not enforce Certificate Transparency or consume
//! browser CRL sets (`OneCRL`, `CRLite`, `CRLSets`). This module inspects and sanitizes PEM
//! trust bundles before admitting network-capable sandbox operations.

use std::env;
use std::fs;
use std::path::Path;

use crate::error::Error;

/// Compromised intermediate (6 TLS + 2 Code-Signing) and 4 root CA CommonName identifiers
/// from the 2026-10-20 eMudhra Intermediate CA Compromise advisory.
pub const COMPROMISED_CA_IDENTIFIERS: &[&str] = &[
    "EM DV TLS CA - G3B",
    "EM DV TLS CA - G3C",
    "EM OV TLS CA - G3B",
    "EM OV TLS CA - G3C",
    "EM EV TLS CA - G3B",
    "EM EV TLS CA - G3C",
    "EM OV CS CA - G3B",
    "EM OV CS CA - G3C",
    "emSign Root TLS CA - G3",
    "emSign Root CS CA - G3",
    "emSign ECC Root CA - G3",
    "AAA Certificate Services",
    "Comodo AAA Services root",
];

/// Default host TLS CA bundle locations checked on Unix platforms.
pub const DEFAULT_HOST_CA_PATHS: &[&str] = &[
    "/etc/ssl/cert.pem",
    "/opt/homebrew/etc/ca-certificates/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
];

/// Verifies that a PEM-encoded CA bundle contains no compromised eMudhra or AAA Certificate
/// Services certificates in either PEM metadata headers or Base64-decoded X.509 DER payloads.
pub fn verify_pem_bundle_clean(pem_bundle: &[u8]) -> Result<(), Error> {
    let text = String::from_utf8_lossy(pem_bundle);
    for &id in COMPROMISED_CA_IDENTIFIERS {
        if text.contains(id) {
            return Err(Error::unavailable(format!(
                "compromised CA identifier '{id}' detected in PEM trust bundle"
            )));
        }
    }

    for der in decode_pem_certificates(&text) {
        if let Some(matched) = find_compromised_identifier_in_der(&der) {
            return Err(Error::unavailable(format!(
                "compromised X.509 certificate '{matched}' detected in DER payload"
            )));
        }
    }

    Ok(())
}

/// Sanitizes a PEM-encoded CA bundle by removing any certificate block (and its associated
/// preceding header comments) that matches [`COMPROMISED_CA_IDENTIFIERS`].
///
/// Returns the sanitized PEM bytes and the number of removed certificates.
pub fn sanitize_pem_bundle(pem_bundle: &[u8]) -> Result<(Vec<u8>, usize), Error> {
    let text = String::from_utf8_lossy(pem_bundle);
    let mut output = String::with_capacity(text.len());
    let mut header_buf = String::new();
    let mut cert_buf = String::new();
    let mut in_cert = false;
    let mut skip_current = false;
    let mut removed = 0usize;

    let matches_text = |line: &str| -> bool {
        COMPROMISED_CA_IDENTIFIERS
            .iter()
            .any(|&id| line.contains(id))
    };

    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if !in_cert
            && (trimmed.starts_with("### ")
                || trimmed.starts_with("=== ")
                || trimmed.starts_with("# Subject:")
                || trimmed.starts_with("# Issuer:"))
        {
            if matches_text(line) {
                skip_current = true;
            }
            header_buf.push_str(line);
            continue;
        }

        if trimmed.starts_with("-----BEGIN CERTIFICATE-----") {
            in_cert = true;
            cert_buf.clear();
            cert_buf.push_str(line);
            continue;
        }

        if in_cert {
            cert_buf.push_str(line);
            if trimmed.starts_with("-----END CERTIFICATE-----") {
                in_cert = false;
                if !skip_current && verify_pem_bundle_clean(cert_buf.as_bytes()).is_err() {
                    skip_current = true;
                }
                if skip_current {
                    removed += 1;
                } else {
                    output.push_str(&header_buf);
                    output.push_str(&cert_buf);
                }
                header_buf.clear();
                cert_buf.clear();
                skip_current = false;
            }
            continue;
        }

        if skip_current {
            continue;
        }

        if !header_buf.is_empty() {
            header_buf.push_str(line);
        } else {
            output.push_str(line);
        }
    }

    if !skip_current && !header_buf.is_empty() {
        output.push_str(&header_buf);
    }

    let bytes = output.into_bytes();
    verify_pem_bundle_clean(&bytes)?;
    Ok((bytes, removed))
}

/// Audits the host's default TLS trust bundle (`SSL_CERT_FILE` and [`DEFAULT_HOST_CA_PATHS`]).
pub fn verify_host_trust_store() -> Result<(), Error> {
    if let Some(env_file) = env::var_os("SSL_CERT_FILE") {
        let path = Path::new(&env_file);
        if path.is_file() {
            let bytes = fs::read(path).map_err(|err| {
                Error::io(format!("cannot read SSL_CERT_FILE {}", path.display())).with_source(err)
            })?;
            verify_pem_bundle_clean(&bytes)?;
            return Ok(());
        }
    }

    if let Ok(home) = env::var("HOME") {
        let sovereign = Path::new(&home)
            .join(".ckodex")
            .join("trust")
            .join("ca-bundle.crt");
        if sovereign.is_file() {
            if let Ok(bytes) = fs::read(&sovereign) {
                verify_pem_bundle_clean(&bytes)?;
                return Ok(());
            }
        }
    }

    for &candidate in DEFAULT_HOST_CA_PATHS {
        let path = Path::new(candidate);
        if let Ok(bytes) = fs::read(path) {
            verify_pem_bundle_clean(&bytes)?;
        }
    }

    Ok(())
}

/// Searches a DER-encoded X.509 certificate payload for any [`COMPROMISED_CA_IDENTIFIERS`] byte sequence.
fn find_compromised_identifier_in_der(der: &[u8]) -> Option<&'static str> {
    for &id in COMPROMISED_CA_IDENTIFIERS {
        let needle = id.as_bytes();
        if needle.len() <= der.len() && der.windows(needle.len()).any(|w| w == needle) {
            return Some(id);
        }
    }
    None
}

/// Extracts and Base64-decodes all `-----BEGIN CERTIFICATE-----` blocks from a PEM bundle.
fn decode_pem_certificates(pem_text: &str) -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64_buf = String::new();

    for line in pem_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN CERTIFICATE-----") {
            in_cert = true;
            b64_buf.clear();
            continue;
        }
        if trimmed.starts_with("-----END CERTIFICATE-----") {
            if in_cert && let Some(decoded) = decode_base64(&b64_buf) {
                certs.push(decoded);
            }
            in_cert = false;
            b64_buf.clear();
            continue;
        }
        if in_cert {
            b64_buf.push_str(trimmed);
        }
    }
    certs
}

/// Decodes standard Base64 input into raw bytes, ignoring ASCII whitespace and `=` padding.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;

    for byte in input.bytes() {
        if byte.is_ascii_whitespace() || byte == b'=' {
            continue;
        }
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    /// Encodes raw bytes as standard Base64 for test fixture construction.
    fn encode_base64(bytes: &[u8]) -> String {
        /// Standard Base64 alphabet table.
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn clean_bundle_passes_verification() {
        let cert_der = b"\x30\x82\x01\x0a\x06\x03\x55\x04\x03\x0c\x0cISRG Root X1";
        let pem = format!(
            "=== Subject: /CN=ISRG Root X1\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            encode_base64(cert_der)
        );
        assert!(verify_pem_bundle_clean(pem.as_bytes()).is_ok());
    }

    #[test]
    fn der_encoded_compromised_emudhra_ca_without_headers_is_rejected() {
        for &cn in &[
            "EM DV TLS CA - G3B",
            "EM OV CS CA - G3B",
            "EM OV CS CA - G3C",
            "emSign Root CS CA - G3",
        ] {
            let mut cert_der = Vec::from(&b"\x30\x82\x01\x20\x06\x03\x55\x04\x03\x0c"[..]);
            cert_der.push(cn.len() as u8);
            cert_der.extend_from_slice(cn.as_bytes());
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                encode_base64(&cert_der)
            );
            let err = verify_pem_bundle_clean(pem.as_bytes()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Unavailable);
            assert!(err.to_string().contains(cn));
        }
    }

    #[test]
    fn sanitize_pem_bundle_removes_compromised_and_preserves_clean() {
        let clean_der = b"\x30\x14\x06\x03\x55\x04\x03\x0c\x0cISRG Root X1";
        let bad_der = b"\x30\x20\x06\x03\x55\x04\x03\x0c\x18AAA Certificate Services";
        let bundle = format!(
            "=== /CN=ISRG Root X1\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n\
             === /CN=AAA Certificate Services\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            encode_base64(clean_der),
            encode_base64(bad_der),
        );

        let (sanitized, removed) = sanitize_pem_bundle(bundle.as_bytes()).unwrap();
        assert_eq!(removed, 1);
        let text = String::from_utf8(sanitized).unwrap();
        assert!(text.contains("ISRG Root X1"));
        assert!(!text.contains("AAA Certificate Services"));
    }

    #[test]
    fn host_trust_store_passes_emudhra_audit() {
        verify_host_trust_store().unwrap();
    }
}
