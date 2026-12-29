//! Zero-leak opaque `SecretToken` and `CredentialVault` enforcing Invariant `IDB-01`.
//!
//! - `Debug` and `Display` on [`SecretToken`] unconditionally render `"[REDACTED]"`.
//! - `Drop` overwrites secret byte buffers using `std::hint::black_box` + `SeqCst` compiler fences.
//! - Serialization of [`SecretToken`] or [`CredentialVault`] into [`JsonValue`] for CAS, Git notes,
//!   or Drongo Mesh gossip is unconditionally rejected with [`BrokerError::VaultSerializationForbidden`].

use std::collections::BTreeMap;
use std::fmt;
use std::hint::black_box;
use std::sync::atomic::{Ordering, compiler_fence};

use interlinked_core::json::JsonValue;
use interlinked_core::secrets::scan_secrets;
use interlinked_core::sha256::sha256_hex;

use crate::BrokerError;

/// Canonical redaction placeholder emitted by all formatting traits on secret wrappers.
pub const REDACTED_LITERAL: &str = "[REDACTED]";

/// Overwrites `buf` in-place with zeroes behind optimization barriers (`#![forbid(unsafe_code)]`).
pub fn zeroize_secret_slice(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        *slot = black_box(0u8);
    }
    compiler_fence(Ordering::SeqCst);
    let _ = black_box(&buf);
}

/// Zero-leak opaque credential wrapper (`Debug`/`Display` -> `"[REDACTED]"`, zeroized on `Drop`).
pub struct SecretToken {
    bytes: Box<[u8]>,
}

impl SecretToken {
    /// Wraps non-empty raw credential bytes inside an exact-sized zeroize-on-drop buffer.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, BrokerError> {
        if raw.is_empty() {
            return Err(BrokerError::InvalidCredential(
                "secret token must not be empty".to_string(),
            ));
        }
        let mut exact = vec![0u8; raw.len()].into_boxed_slice();
        exact.copy_from_slice(raw);
        Ok(Self { bytes: exact })
    }

    /// Wraps a non-empty UTF-8 secret token string, trimming surrounding whitespace.
    pub fn from_secret_str(raw: &str) -> Result<Self, BrokerError> {
        let trimmed = raw.trim();
        Self::from_bytes(trimmed.as_bytes())
    }

    /// Returns the byte length of the sealed credential without exposing its contents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the token has zero length (always `false` for valid [`SecretToken`]s).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Constant-time byte comparison immune to early-exit prefix timing side channels.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let len_diff = self.bytes.len() ^ other.bytes.len();
        let min_len = self.bytes.len().min(other.bytes.len());
        let mut acc = 0u8;
        for i in 0..min_len {
            acc |= self.bytes[i] ^ other.bytes[i];
        }
        black_box(len_diff == 0 && acc == 0)
    }

    /// Domain-separated SHA-256 fingerprint for local diagnostics without revealing secret bytes.
    #[must_use]
    pub fn domain_fingerprint(&self) -> String {
        let prefix = b"interlinked.broker.secret.v1\0";
        let mut buf = vec![0u8; prefix.len() + self.bytes.len()];
        buf[..prefix.len()].copy_from_slice(prefix);
        buf[prefix.len()..].copy_from_slice(&self.bytes);
        let digest = sha256_hex(&buf);
        zeroize_secret_slice(&mut buf);
        digest
    }

    /// Closure-scoped borrow strictly for outbound HTTPS `Authorization` header injection.
    pub fn with_exposed_bytes<R, F>(&self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.bytes)
    }

    /// Explicitly forbidden per Invariant `IDB-01`: secrets may never convert into [`JsonValue`]s
    /// destined for CAS blobs, Git notes, or Drongo Mesh gossip frames.
    pub fn try_to_json_value(&self) -> Result<JsonValue, BrokerError> {
        Err(BrokerError::VaultSerializationForbidden)
    }
}

impl Drop for SecretToken {
    fn drop(&mut self) {
        zeroize_secret_slice(&mut self.bytes);
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_LITERAL)
    }
}

impl fmt::Display for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_LITERAL)
    }
}

/// Source mechanism of a sealed credential inside [`CredentialVault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    /// User-supplied BYOK API key stored in OS DPAPI / Keychain / Secret Service.
    ByokApiKey,
    /// OAuth 2.1 `S256` PKCE bearer token with optional expiration timestamp (`unix_ms`).
    OAuthPkce { expires_at_ms: Option<u64> },
    /// Local loopback / ACP CLI harness capability token.
    LocalHarness,
}

impl CredentialKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ByokApiKey => "byok_api_key",
            Self::OAuthPkce { .. } => "oauth_pkce",
            Self::LocalHarness => "local_harness",
        }
    }
}

/// One sealed account credential entry managed by [`CredentialVault`].
pub struct CredentialEntry {
    pub credential_id: String,
    pub provider_id: String,
    pub account_id: String,
    pub kind: CredentialKind,
    token: SecretToken,
}

impl CredentialEntry {
    /// Returns a reference to the opaque [`SecretToken`].
    #[must_use]
    pub fn token(&self) -> &SecretToken {
        &self.token
    }

    /// Checks whether this credential has not expired as of `now_ms`.
    #[must_use]
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        match self.kind {
            CredentialKind::OAuthPkce {
                expires_at_ms: Some(exp),
            } => now_ms < exp,
            CredentialKind::ByokApiKey
            | CredentialKind::OAuthPkce {
                expires_at_ms: None,
            }
            | CredentialKind::LocalHarness => true,
        }
    }
}

impl fmt::Debug for CredentialEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialEntry")
            .field("credential_id", &self.credential_id)
            .field("provider_id", &self.provider_id)
            .field("account_id", &self.account_id)
            .field("kind", &self.kind)
            .field("token", &REDACTED_LITERAL)
            .finish()
    }
}

/// In-memory zero-leak credential store enforcing Invariant `IDB-01` against CAS/Git-note leaks.
#[derive(Default)]
pub struct CredentialVault {
    entries: BTreeMap<String, CredentialEntry>,
}

impl CredentialVault {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Seals and stores a credential under `credential_id` (zeroizing any replaced token on drop).
    pub fn insert(
        &mut self,
        credential_id: impl Into<String>,
        provider_id: impl Into<String>,
        account_id: impl Into<String>,
        kind: CredentialKind,
        token: SecretToken,
    ) {
        let id = credential_id.into();
        let entry = CredentialEntry {
            credential_id: id.clone(),
            provider_id: provider_id.into(),
            account_id: account_id.into(),
            kind,
            token,
        };
        self.entries.insert(id, entry);
    }

    /// Looks up a sealed [`CredentialEntry`] by `credential_id`.
    pub fn get(&self, credential_id: &str) -> Result<&CredentialEntry, BrokerError> {
        self.entries
            .get(credential_id)
            .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))
    }

    /// Revokes and immediately zeroizes a stored credential.
    pub fn revoke(&mut self, credential_id: &str) -> bool {
        self.entries.remove(credential_id).is_some()
    }

    /// Drops and zeroizes every credential in the vault.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Returns ordered references to all sealed entries for binary OS-sealed vault persistence.
    #[must_use]
    pub fn entries_ordered(&self) -> Vec<&CredentialEntry> {
        self.entries.values().collect()
    }

    /// Explicitly forbidden per Invariant `IDB-01`: the vault cannot be serialized to [`JsonValue`].
    pub fn try_to_json_value(&self) -> Result<JsonValue, BrokerError> {
        Err(BrokerError::VaultSerializationForbidden)
    }

    /// Produces a strictly redacted inventory summary safe for local UI/CLI status display.
    #[must_use]
    pub fn redacted_inventory_json(&self) -> JsonValue {
        let mut items = Vec::with_capacity(self.entries.len());
        for entry in self.entries.values() {
            let mut map = BTreeMap::new();
            map.insert(
                "credential_id".to_string(),
                JsonValue::Str(entry.credential_id.clone()),
            );
            map.insert(
                "provider_id".to_string(),
                JsonValue::Str(entry.provider_id.clone()),
            );
            map.insert(
                "account_id".to_string(),
                JsonValue::Str(entry.account_id.clone()),
            );
            map.insert(
                "kind".to_string(),
                JsonValue::Str(entry.kind.as_str().to_string()),
            );
            map.insert(
                "secret".to_string(),
                JsonValue::Str(REDACTED_LITERAL.to_string()),
            );
            items.push(JsonValue::Object(map));
        }
        JsonValue::Array(items)
    }

    /// Enforces `IDB-01` before writing any [`JsonValue`] into CAS, `refs/notes/*`, or Mesh frames,
    /// failing closed if any active vault token or recognized API secret pattern appears anywhere.
    pub fn verify_no_secret_leak_in_json(&self, payload: &JsonValue) -> Result<(), BrokerError> {
        let active_secrets: Vec<&[u8]> = self
            .entries
            .values()
            .map(|e| e.token.bytes.as_ref())
            .collect();
        inspect_json_for_secrets(payload, &active_secrets)
    }
}

impl fmt::Debug for CredentialVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialVault")
            .field("entry_count", &self.entries.len())
            .field("secrets", &REDACTED_LITERAL)
            .finish()
    }
}

impl fmt::Display for CredentialVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CredentialVault({} entries, {})",
            self.entries.len(),
            REDACTED_LITERAL
        )
    }
}

fn inspect_json_for_secrets(
    value: &JsonValue,
    active_secrets: &[&[u8]],
) -> Result<(), BrokerError> {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => Ok(()),
        JsonValue::Str(s) => check_string_for_secret(s, active_secrets),
        JsonValue::Array(items) => {
            for item in items {
                inspect_json_for_secrets(item, active_secrets)?;
            }
            Ok(())
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                check_string_for_secret(k, active_secrets)?;
                inspect_json_for_secrets(v, active_secrets)?;
            }
            Ok(())
        }
    }
}

fn check_string_for_secret(text: &str, active_secrets: &[&[u8]]) -> Result<(), BrokerError> {
    let haystack = text.as_bytes();
    for &secret in active_secrets {
        if !secret.is_empty() && contains_subslice(haystack, secret) {
            return Err(BrokerError::VaultSerializationForbidden);
        }
    }
    if !scan_secrets(text).is_empty() {
        return Err(BrokerError::VaultSerializationForbidden);
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_token_always_redacts_debug_and_display_and_forbids_json() {
        let raw_secret = format!("tok_live_{}", "ultra_sensitive_99887766");
        let token = SecretToken::from_secret_str(&raw_secret).unwrap();

        assert_eq!(format!("{token}"), "[REDACTED]");
        assert_eq!(format!("{token:?}"), "[REDACTED]");
        assert!(!format!("{token:?}").contains("ultra_sensitive"));
        assert_eq!(token.len(), raw_secret.len());
        assert_eq!(
            token.try_to_json_value(),
            Err(BrokerError::VaultSerializationForbidden)
        );

        let same = SecretToken::from_secret_str(&raw_secret).unwrap();
        let diff = SecretToken::from_secret_str("tok_live_other_value_1122").unwrap();
        assert!(token.ct_eq(&same));
        assert!(!token.ct_eq(&diff));

        let mut header_ok = false;
        token.with_exposed_bytes(|bytes| {
            header_ok = bytes == raw_secret.as_bytes();
        });
        assert!(header_ok);
    }

    #[test]
    fn zeroize_secret_slice_wipes_buffer_bytes() {
        let mut buf = *b"ephemeral-oauth-refresh-secret";
        zeroize_secret_slice(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn vault_blocks_json_serialization_and_detects_cas_or_notes_secret_leaks() {
        let secret_val = format!("byok_custom_{}", "secret_payload_424242");
        let mut vault = CredentialVault::new();
        vault.insert(
            "cred-primary",
            "anthropic",
            "acct-1",
            CredentialKind::OAuthPkce {
                expires_at_ms: Some(2_000_000),
            },
            SecretToken::from_secret_str(&secret_val).unwrap(),
        );

        assert!(!format!("{vault:?}").contains(&secret_val));
        assert!(!format!("{vault}").contains(&secret_val));
        assert_eq!(
            vault.try_to_json_value(),
            Err(BrokerError::VaultSerializationForbidden)
        );

        // Redacted inventory must pass leak verification and never contain the secret
        let inventory = vault.redacted_inventory_json();
        let serialized = inventory.to_compact_string();
        assert!(!serialized.contains(&secret_val));
        assert!(serialized.contains("[REDACTED]"));
        assert!(vault.verify_no_secret_leak_in_json(&inventory).is_ok());

        // Attempting to persist a JsonValue containing the vault token into CAS/notes MUST fail!
        let mut leaky_note = BTreeMap::new();
        leaky_note.insert(
            "header".to_string(),
            JsonValue::Str(format!("Bearer {secret_val}")),
        );
        let leaky_json = JsonValue::Object(leaky_note);
        assert_eq!(
            vault.verify_no_secret_leak_in_json(&leaky_json),
            Err(BrokerError::VaultSerializationForbidden)
        );

        // OAuth expiry check
        let entry = vault.get("cred-primary").unwrap();
        assert!(entry.is_valid_at(1_500_000));
        assert!(!entry.is_valid_at(2_000_000));

        assert!(vault.revoke("cred-primary"));
        assert!(vault.is_empty());
    }

    #[test]
    fn broker_crate_sources_contain_zero_secret_scanner_hits() {
        for src in [
            include_str!("lib.rs"),
            include_str!("sse.rs"),
            include_str!("cache_sanitize.rs"),
            include_str!("quota.rs"),
            include_str!("vault.rs"),
            include_str!("transport.rs"),
            include_str!("driver.rs"),
            include_str!("cache_forensics.rs"),
            include_str!("spill_ledger.rs"),
            include_str!("stream_executor.rs"),
        ] {
            assert!(scan_secrets(src).is_empty());
        }
    }
}
