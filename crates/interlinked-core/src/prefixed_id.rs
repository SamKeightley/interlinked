//! Zero-dependency Crockford Base32 sortable prefixed identifiers.
//!
//! Format: `<lowercase_ascii_prefix>_<26_char_crockford_base32>`.
//! - Double-click selectable with zero hyphens.
//! - 128-bit payload: 48-bit big-endian Unix timestamp (ms) + 80-bit entropy.
//! - Lexicographic order equals chronological order for identical prefixes.

use std::fmt;
use std::str::FromStr;

use crate::CoreError;

/// Maximum 48-bit timestamp in milliseconds (`2^48 - 1`).
pub const MAX_TIMESTAMP_MS: u64 = (1u64 << 48) - 1;

const MAX_PREFIX_LEN: usize = 32;
const TIMESTAMP_CHARS: usize = 10;
const ENTROPY_CHARS: usize = 16;
const PAYLOAD_LEN: usize = TIMESTAMP_CHARS + ENTROPY_CHARS;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const INVALID_DIGIT: u8 = 0xFF;

const DECODE_TABLE: [u8; 128] = {
    let mut table = [INVALID_DIGIT; 128];
    let mut i = 0;
    while i < 32 {
        table[CROCKFORD_ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    table
};

/// A sortable, double-click-selectable Crockford Base32 prefixed identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixedId {
    raw: String,
}

impl PrefixedId {
    /// Constructs a `PrefixedId` from a validated prefix, 48-bit timestamp in
    /// milliseconds, and 80 bits of entropy.
    pub fn from_parts(
        prefix: &str,
        timestamp_ms: u64,
        entropy: [u8; 10],
    ) -> Result<Self, CoreError> {
        validate_prefix(prefix)?;
        if timestamp_ms > MAX_TIMESTAMP_MS {
            return Err(CoreError::MalformedConfig(format!(
                "prefixed id timestamp {timestamp_ms} exceeds 48-bit maximum {MAX_TIMESTAMP_MS}"
            )));
        }

        let mut raw = String::with_capacity(prefix.len() + 1 + PAYLOAD_LEN);
        raw.push_str(prefix);
        raw.push('_');
        encode_timestamp(timestamp_ms, &mut raw);
        encode_entropy(entropy, &mut raw);
        Ok(Self { raw })
    }

    /// Parses and validates a canonical `<prefix>_<26_char_crockford_base32>` ID.
    ///
    /// Splits on the last `_` so multi-segment prefixes such as `agent_run` are
    /// supported, and strictly rejects hyphens, lowercase payload characters,
    /// ambiguous letters (`I`, `L`, `O`, `U`), wrong lengths, and 128-bit overflows.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let Some((prefix, payload)) = raw.rsplit_once('_') else {
            return Err(CoreError::MalformedConfig(
                "prefixed id must contain '_' separator".to_string(),
            ));
        };
        validate_prefix(prefix)?;
        validate_payload(payload)?;
        Ok(Self {
            raw: raw.to_string(),
        })
    }

    /// Returns the lowercase ASCII prefix before the final `_`.
    pub fn prefix(&self) -> &str {
        let prefix_end = self.raw.len().saturating_sub(PAYLOAD_LEN + 1);
        self.raw.get(..prefix_end).unwrap_or("")
    }

    /// Extracts the 48-bit millisecond timestamp from the Crockford Base32 payload.
    pub fn timestamp_ms(&self) -> u64 {
        let mut ts: u64 = 0;
        for &b in self.payload().as_bytes().iter().take(TIMESTAMP_CHARS) {
            let digit = u64::from(decode_crockford_byte(b).unwrap_or(0));
            ts = (ts << 5) | digit;
        }
        ts
    }

    /// Returns the full canonical `<prefix>_<payload>` string representation.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns a log-safe redacted form `<prefix>_<first4>...<last4>`.
    pub fn redact_for_log(&self) -> String {
        let payload = self.payload();
        let first4 = payload.get(..4).unwrap_or("");
        let last4 = payload.get(PAYLOAD_LEN.saturating_sub(4)..).unwrap_or("");
        format!("{}_{first4}...{last4}", self.prefix())
    }

    fn payload(&self) -> &str {
        let payload_start = self.raw.len().saturating_sub(PAYLOAD_LEN);
        self.raw.get(payload_start..).unwrap_or("")
    }
}

impl fmt::Display for PrefixedId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for PrefixedId {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl FromStr for PrefixedId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn validate_prefix(prefix: &str) -> Result<(), CoreError> {
    if prefix.is_empty() {
        return Err(CoreError::MalformedConfig(
            "prefixed id prefix must not be empty".to_string(),
        ));
    }
    if prefix.len() > MAX_PREFIX_LEN {
        return Err(CoreError::MalformedConfig(format!(
            "prefixed id prefix '{prefix}' exceeds {MAX_PREFIX_LEN} characters"
        )));
    }
    if prefix.ends_with('_') {
        return Err(CoreError::MalformedConfig(format!(
            "prefixed id prefix '{prefix}' must not end with '_'"
        )));
    }
    let bytes = prefix.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(CoreError::MalformedConfig(
            "prefixed id prefix must not be empty".to_string(),
        ));
    };
    if !first.is_ascii_lowercase() {
        return Err(CoreError::MalformedConfig(format!(
            "prefixed id prefix '{prefix}' must start with [a-z]"
        )));
    }
    let valid_chars = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
    if !valid_chars {
        return Err(CoreError::MalformedConfig(format!(
            "prefixed id prefix '{prefix}' must match [a-z][a-z0-9_]*"
        )));
    }
    Ok(())
}

fn validate_payload(payload: &str) -> Result<(), CoreError> {
    let bytes = payload.as_bytes();
    if bytes.len() != PAYLOAD_LEN {
        return Err(CoreError::MalformedConfig(format!(
            "prefixed id payload must be {PAYLOAD_LEN} Crockford Base32 chars, got {}",
            bytes.len()
        )));
    }
    let Some(&first) = bytes.first() else {
        return Err(CoreError::MalformedConfig(
            "prefixed id payload must not be empty".to_string(),
        ));
    };
    let Some(first_digit) = decode_crockford_byte(first) else {
        return Err(CoreError::MalformedConfig(format!(
            "invalid Crockford Base32 byte 0x{first:02x} in prefixed id payload"
        )));
    };
    if first_digit > 7 {
        return Err(CoreError::MalformedConfig(
            "prefixed id payload overflows 128-bit range".to_string(),
        ));
    }
    for &b in bytes.iter().skip(1) {
        if decode_crockford_byte(b).is_none() {
            return Err(CoreError::MalformedConfig(format!(
                "invalid Crockford Base32 byte 0x{b:02x} in prefixed id payload"
            )));
        }
    }
    Ok(())
}

fn decode_crockford_byte(b: u8) -> Option<u8> {
    let digit = *DECODE_TABLE.get(usize::from(b))?;
    if digit == INVALID_DIGIT {
        None
    } else {
        Some(digit)
    }
}

fn encode_timestamp(timestamp_ms: u64, out: &mut String) {
    for i in 0..TIMESTAMP_CHARS {
        let shift = (TIMESTAMP_CHARS - 1 - i) * 5;
        let idx = ((timestamp_ms >> shift) & 0x1F) as usize;
        if let Some(&ch) = CROCKFORD_ALPHABET.get(idx) {
            out.push(ch as char);
        }
    }
}

fn encode_entropy(entropy: [u8; 10], out: &mut String) {
    let mut bits: u128 = 0;
    for byte in entropy {
        bits = (bits << 8) | u128::from(byte);
    }
    for i in 0..ENTROPY_CHARS {
        let shift = (ENTROPY_CHARS - 1 - i) * 5;
        let idx = ((bits >> shift) & 0x1F) as usize;
        if let Some(&ch) = CROCKFORD_ALPHABET.get(idx) {
            out.push(ch as char);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn round_trips_exact_48_bit_timestamps_and_multi_segment_prefixes() -> Result<(), CoreError> {
        let samples = [
            0_u64,
            1,
            42,
            1_700_000_000_000,
            0x0000_1234_5678_9ABC,
            MAX_TIMESTAMP_MS,
        ];
        let entropy = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC];

        for ts in samples {
            let id = PrefixedId::from_parts("agent_run", ts, entropy)?;
            assert_eq!(id.prefix(), "agent_run");
            assert_eq!(id.timestamp_ms(), ts);
            assert!(!id.as_str().contains('-'));
            assert_eq!(id.as_str().len(), "agent_run".len() + 1 + PAYLOAD_LEN);

            let reparsed = PrefixedId::parse(id.as_str())?;
            assert_eq!(reparsed, id);
            assert_eq!(reparsed.timestamp_ms(), ts);
            assert_eq!(reparsed.to_string(), id.as_str());
        }

        // Reject 49-bit overflow timestamp
        assert!(PrefixedId::from_parts("run", MAX_TIMESTAMP_MS + 1, entropy).is_err());
        Ok(())
    }

    #[test]
    fn orders_chronologically_for_identical_prefix() -> Result<(), CoreError> {
        let timestamps = [
            0_u64,
            1,
            1_000,
            1_700_000_000_000,
            1_700_000_000_001,
            MAX_TIMESTAMP_MS,
        ];
        let mut ids = Vec::new();
        for (i, ts) in timestamps.iter().enumerate() {
            // Even with decreasing entropy, higher timestamps must sort later.
            let fill = u8::try_from(255usize.saturating_sub(i)).unwrap_or(0);
            ids.push(PrefixedId::from_parts("task", *ts, [fill; 10])?);
        }

        for pair in ids.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(pair[0].as_str() < pair[1].as_str());
        }

        // Equal timestamps sort by entropy bytes
        let low_entropy = PrefixedId::from_parts("task", 123_456, [0x00; 10])?;
        let high_entropy = PrefixedId::from_parts("task", 123_456, [0xFF; 10])?;
        assert!(low_entropy < high_entropy);

        let mut set = HashSet::new();
        set.insert(low_entropy.clone());
        set.insert(high_entropy);
        assert!(set.contains(&low_entropy));
        Ok(())
    }

    #[test]
    fn redacts_for_log_with_prefix_first4_and_last4() -> Result<(), CoreError> {
        let id = PrefixedId::from_parts("job", 0, [0xFF; 10])?;
        assert_eq!(id.as_str(), "job_0000000000ZZZZZZZZZZZZZZZZ");
        assert_eq!(id.redact_for_log(), "job_0000...ZZZZ");

        let max_id = PrefixedId::from_parts("agent_job", MAX_TIMESTAMP_MS, [0x00; 10])?;
        assert_eq!(max_id.as_str(), "agent_job_7ZZZZZZZZZ0000000000000000");
        assert_eq!(max_id.redact_for_log(), "agent_job_7ZZZ...0000");
        Ok(())
    }

    #[test]
    fn rejects_hyphens_invalid_chars_wrong_length_and_bad_prefixes() {
        let valid_payload = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

        // Prefix validation failures
        assert!(PrefixedId::parse(valid_payload).is_err());
        assert!(PrefixedId::parse(&format!("_{valid_payload}")).is_err());
        assert!(PrefixedId::parse(&format!("Run_{valid_payload}")).is_err());
        assert!(PrefixedId::parse(&format!("1run_{valid_payload}")).is_err());
        assert!(PrefixedId::parse(&format!("my-run_{valid_payload}")).is_err());
        assert!(PrefixedId::parse(&format!("run__{valid_payload}")).is_err());
        let too_long_prefix = "a".repeat(33);
        assert!(PrefixedId::parse(&format!("{too_long_prefix}_{valid_payload}")).is_err());
        let max_prefix = "a".repeat(32);
        assert!(PrefixedId::parse(&format!("{max_prefix}_{valid_payload}")).is_ok());

        // Payload validation failures: hyphens, lowercase, ambiguous I/L/O/U, wrong length, overflow
        assert!(PrefixedId::parse("run_01ARZ3NDEK-TSV4RRFFQ69G5FA").is_err());
        assert!(PrefixedId::parse("run_01arz3ndektsv4rrffq69g5fav").is_err());
        assert!(PrefixedId::parse("run_01ARZ3NDEKTSV4RRFFQ69G5FAI").is_err());
        assert!(PrefixedId::parse("run_01ARZ3NDEKTSV4RRFFQ69G5FAL").is_err());
        assert!(PrefixedId::parse("run_01ARZ3NDEKTSV4RRFFQ69G5FAO").is_err());
        assert!(PrefixedId::parse("run_01ARZ3NDEKTSV4RRFFQ69G5FAU").is_err());
        assert!(PrefixedId::parse("run_01ARZ3NDEKTSV4RRFFQ69G5FA").is_err());
        assert!(PrefixedId::parse("run_01ARZ3NDEKTSV4RRFFQ69G5FAVV").is_err());
        assert!(PrefixedId::parse("run_80000000000000000000000000").is_err());
    }
}
