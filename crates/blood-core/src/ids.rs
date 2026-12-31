//! Strongly-typed domain identifiers and validated 64-char BLAKE3 blob hashes.

use crate::error::{BloodError, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Returns current UNIX epoch timestamp in milliseconds.
#[must_use]
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Generates a sortable, collision-resistant prefixed identifier containing
/// millisecond timestamp, process ID, monotonic sequence, and OS random entropy.
#[must_use]
pub fn generate_prefixed_id(prefix: &str) -> String {
    let ts = now_ms();
    let pid = std::process::id();
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut entropy = [0u8; 4];
    let rand_u32 = if getrandom::getrandom(&mut entropy).is_ok() {
        u32::from_be_bytes(entropy)
    } else {
        // Fallback mix if OS RNG is temporarily unavailable.
        (seq as u32).wrapping_mul(0x9e37_79b9) ^ pid
    };
    format!("{prefix}_{ts:013x}_{pid:05x}_{seq:06x}_{rand_u32:08x}")
}

fn validate_non_empty(kind: &'static str, value: impl Into<String>) -> Result<String> {
    let s = value.into();
    if s.is_empty() || s.trim().is_empty() {
        return Err(BloodError::InvalidId { kind, value: s });
    }
    Ok(s)
}

/// Unique identifier for a recording session.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SessionId(String);

impl SessionId {
    /// Validates and constructs a [`SessionId`].
    pub fn new(value: impl Into<String>) -> Result<Self> {
        Ok(Self(validate_non_empty("session", value)?))
    }

    /// Generates a new sortable [`SessionId`].
    #[must_use]
    pub fn generate() -> Self {
        Self(generate_prefixed_id("sess"))
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SessionId {
    type Err = BloodError;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Unique identifier for a causal step in the flight recorder DAG.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct StepId(String);

impl StepId {
    /// Validates and constructs a [`StepId`].
    pub fn new(value: impl Into<String>) -> Result<Self> {
        Ok(Self(validate_non_empty("step", value)?))
    }

    /// Generates a new sortable [`StepId`].
    #[must_use]
    pub fn generate() -> Self {
        Self(generate_prefixed_id("step"))
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StepId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for StepId {
    type Err = BloodError;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl<'de> Deserialize<'de> for StepId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Unique identifier for a logical CoW branch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BranchId(String);

impl BranchId {
    /// Validates and constructs a [`BranchId`].
    pub fn new(value: impl Into<String>) -> Result<Self> {
        Ok(Self(validate_non_empty("branch", value)?))
    }

    /// Generates a new sortable [`BranchId`].
    #[must_use]
    pub fn generate() -> Self {
        Self(generate_prefixed_id("br"))
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BranchId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BranchId {
    type Err = BloodError;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl<'de> Deserialize<'de> for BranchId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated 64-character lowercase hexadecimal BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BlobHash(String);

impl BlobHash {
    /// Expected length in hex characters for a 256-bit BLAKE3 digest.
    pub const HEX_LEN: usize = 64;

    /// Validates a 64-character lowercase BLAKE3 hex string.
    pub fn parse(hex: impl Into<String>) -> Result<Self> {
        let s = hex.into();
        if s.len() != Self::HEX_LEN {
            return Err(BloodError::InvalidHash {
                value: s,
                reason: format!("expected {} hex characters", Self::HEX_LEN),
            });
        }
        if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(BloodError::InvalidHash {
                value: s,
                reason: "must contain only lowercase hexadecimal characters (0-9, a-f)".to_owned(),
            });
        }
        Ok(Self(s))
    }

    /// Computes the BLAKE3 [`BlobHash`] of raw bytes.
    #[must_use]
    pub fn hash_bytes(bytes: &[u8]) -> Self {
        let hex = blake3::hash(bytes).to_hex().to_string();
        Self(hex)
    }

    /// Returns the full 64-char hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the 2-char shard directory prefix.
    #[must_use]
    pub fn shard_prefix(&self) -> &str {
        &self.0[..2]
    }

    /// Returns the remaining 62-char object filename suffix.
    #[must_use]
    pub fn shard_suffix(&self) -> &str {
        &self.0[2..]
    }
}

impl fmt::Display for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BlobHash {
    type Err = BloodError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for BlobHash {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_hash_validation_and_sharding() -> Result<()> {
        let hash = BlobHash::hash_bytes(b"blood-flight-recorder");
        assert_eq!(hash.as_str().len(), 64);
        assert_eq!(hash.shard_prefix().len(), 2);
        assert_eq!(hash.shard_suffix().len(), 62);
        assert_eq!(
            format!("{}{}", hash.shard_prefix(), hash.shard_suffix()),
            hash.as_str()
        );

        let parsed = BlobHash::parse(hash.as_str())?;
        assert_eq!(parsed, hash);

        assert!(BlobHash::parse("too_short").is_err());
        assert!(BlobHash::parse("A".repeat(64)).is_err());
        assert!(BlobHash::parse("z".repeat(64)).is_err());
        Ok(())
    }

    #[test]
    fn id_validation_rejects_blank() -> Result<()> {
        assert!(SessionId::new("").is_err());
        assert!(SessionId::new("   ").is_err());
        assert!(StepId::new("").is_err());
        assert!(BranchId::new("").is_err());

        let s1 = SessionId::generate();
        let s2 = SessionId::generate();
        assert_ne!(s1, s2);
        Ok(())
    }
}
