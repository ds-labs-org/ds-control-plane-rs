//! Whether a credential has been revoked: its `credentialStatus` entries
//! against the lists they name, a Bitstring Status List (VC Data Model 2.0) or
//! a StatusList2021 (VC 1.1, with the `vc11` feature). As in EDC, a status that
//! can't be determined counts as a refusal.

use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use crate::verify::{Fetched, once, read_limited};
use crate::{Dcp, DcpError};

/// The shortest list Bitstring Status List allows, in bits: a shorter one
/// tells its issuer which holder is being checked.
const MIN_BITSTRING_BITS: usize = 131_072;

/// The largest list read, as a JWT and once decompressed (67 million
/// credentials).
const MAX_LIST_JWT_BYTES: usize = 4 * 1024 * 1024;
const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;

/// One entry of a credential's `credentialStatus`.
struct StatusEntry<'a> {
    purpose: &'a str,
    index: usize,
    list_url: &'a str,
    min_bits: usize,
}

impl<'a> StatusEntry<'a> {
    fn read(entry: &'a Value) -> Result<Self, String> {
        let text = |name: &str| {
            let value = entry.get(name).and_then(Value::as_str);
            value.ok_or_else(|| format!("the status has no `{name}`"))
        };
        let min_bits = match text("type")? {
            "BitstringStatusListEntry" => MIN_BITSTRING_BITS,
            #[cfg(feature = "vc11")]
            "StatusList2021Entry" => 0,
            other => return Err(format!("the status type '{other}' is not supported")),
        };
        if entry.get("statusSize").is_some_and(|size| *size != 1) {
            return Err("only a `statusSize` of 1 is supported".to_string());
        }
        let purpose = text("statusPurpose")?;
        if purpose == "message" {
            // The meaning of either value is the issuer's own.
            return Err("the status purpose 'message' is not supported".to_string());
        }
        let index = match &entry["statusListIndex"] {
            Value::String(index) => index.parse().ok(),
            index => index.as_u64().and_then(|i| usize::try_from(i).ok()),
        };
        Ok(Self {
            purpose,
            index: index.ok_or("the status has no valid `statusListIndex`")?,
            list_url: text("statusListCredential")?,
            min_bits,
        })
    }

    /// This entry's bit in `list`, a status list credential.
    fn is_set(&self, list: &Value) -> Result<bool, String> {
        let subject = &list["credentialSubject"];
        let same_purpose = match &subject["statusPurpose"] {
            Value::Array(purposes) => purposes.iter().any(|p| p == self.purpose),
            purpose => purpose == self.purpose,
        };
        if !same_purpose {
            return Err(format!("the list is not for '{}'", self.purpose));
        }
        let encoded = subject["encodedList"].as_str();
        let bits = decode_list(encoded.ok_or("the list has no `encodedList`")?)?;
        if bits.len() * 8 < self.min_bits {
            return Err(format!("the list has fewer than {} bits", self.min_bits));
        }
        let byte = bits.get(self.index / 8);
        let byte = byte.ok_or_else(|| format!("the list has no bit {}", self.index))?;
        Ok(byte & (0x80 >> (self.index % 8)) != 0)
    }
}

/// The GZIP-compressed bits of an `encodedList`: multibase base64url (`u`) in
/// Bitstring Status List, base64 in StatusList2021, which issuers read either
/// way. GZIP in base64 starts with `H4sI`, so the `u` is never part of it.
fn decode_list(encoded: &str) -> Result<Vec<u8>, String> {
    let encoded = encoded.strip_prefix('u').unwrap_or(encoded);
    let url_safe = encoded.replace('+', "-").replace('/', "_");
    let gzipped = URL_SAFE_NO_PAD
        .decode(url_safe.trim_end_matches('='))
        .map_err(|e| format!("the list is not in base64: {e}"))?;
    let mut bits = Vec::new();
    flate2::read::GzDecoder::new(gzipped.as_slice())
        .take(MAX_LIST_BYTES as u64 + 1)
        .read_to_end(&mut bits)
        .map_err(|e| format!("the list can't be decompressed: {e}"))?;
    if bits.len() > MAX_LIST_BYTES {
        return Err("the list is too large".to_string());
    }
    Ok(bits)
}

impl Dcp {
    /// Fails if a status of the credential `vc` is set (revoked, suspended...)
    /// or can't be determined.
    pub(crate) async fn check_status(
        &self,
        vc: &Value,
        now: u64,
        fetched: &Fetched,
    ) -> Result<(), DcpError> {
        let entries = match vc.get("credentialStatus") {
            None => return Ok(()),
            Some(Value::Array(entries)) => entries.as_slice(),
            Some(entry) => std::slice::from_ref(entry),
        };
        for entry in entries {
            let entry = StatusEntry::read(entry).map_err(DcpError::CredentialStatus)?;
            let fetch = self.status_list(entry.list_url, now, fetched);
            let list = once(&fetched.lists, entry.list_url, fetch).await;
            let list = list.map_err(|e| format!("{}: {e}", entry.list_url));
            let is_set = list.and_then(|list| entry.is_set(&list));
            if is_set.map_err(DcpError::CredentialStatus)? {
                return Err(DcpError::CredentialRevoked(entry.purpose.to_string()));
            }
        }
        Ok(())
    }

    /// The status list credential at `url`, checked as any credential: signed
    /// by a trusted issuer, and valid now.
    async fn status_list(&self, url: &str, now: u64, fetched: &Fetched) -> Result<Value, String> {
        if !self.config.insecure_http && !url.starts_with("https://") {
            return Err("not https".to_string());
        }
        self.outbound.check_url(url).map_err(|e| e.to_string())?;
        let request = self.http.get(url).header("Accept", "application/vc+jwt");
        let response = request.send().await.map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("answered {}", response.status()));
        }
        let body = read_limited(response, MAX_LIST_JWT_BYTES).await?;
        let jws = String::from_utf8(body).map_err(|e| e.to_string())?;
        let (credential, _) = self
            .verify_issued(jws.trim(), now, fetched)
            .await
            .map_err(|e| e.to_string())?;
        Ok(credential.vc().clone())
    }
}
