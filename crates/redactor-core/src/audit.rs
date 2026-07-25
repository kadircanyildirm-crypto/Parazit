//! Value-free audit views and evidence hashing.
//!
//! These types deliberately omit the raw `value` so they can be logged, stored,
//! or shipped to a central system without leaking PII — the core promise of the
//! project ("audit kaydinda ham veri yer almaz").

use core::fmt::Write as _;
use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::EntityKind;

/// A value-free view of a single finding: position, kind, placeholder and an
/// optional evidence hash — never the raw matched text.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
#[derive(Debug, Clone, PartialEq)]
pub struct AuditFinding {
    pub kind: &'static str,
    pub start: usize,
    pub end: usize,
    pub placeholder: String,
    pub confidence: f32,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub evidence: Option<String>,
}

/// A value-free audit record for a whole redaction pass.
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
#[derive(Debug, Clone, PartialEq)]
pub struct AuditRecord {
    pub total: usize,
    pub counts: BTreeMap<String, usize>,
    pub findings: Vec<AuditFinding>,
}

/// `HMAC-SHA256(salt, kind | 0x1f | value)` as lowercase hex.
///
/// This lets an authorized party later *prove* that a specific known plaintext
/// was redacted (recompute the digest and compare) without the engine ever
/// having to store the plaintext. The salt must stay inside the boundary.
pub(crate) fn evidence_digest(kind: EntityKind, salt: &[u8], value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(salt).expect("HMAC accepts any key length");
    mac.update(kind.as_str().as_bytes());
    mac.update(&[0x1f]);
    mac.update(value.as_bytes());
    let bytes = mac.finalize().into_bytes();

    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes.iter() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}
