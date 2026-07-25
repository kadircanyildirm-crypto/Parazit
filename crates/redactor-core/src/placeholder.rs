//! Placeholder generation: counter mode and deterministic HMAC pseudonymization.

use core::fmt::Write as _;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{EntityKind, MaskStrategy, RedactorConfig};

/// Number of HMAC bytes kept in a pseudonym token. 16 bytes = 128 bits, which
/// pushes the birthday-collision bound far beyond any realistic corpus so that
/// two distinct entities never silently share a token (which would corrupt the
/// advertised cross-document join).
const HMAC_TOKEN_BYTES: usize = 16;

/// Generates placeholders, honoring each kind's configured [`MaskStrategy`].
pub(crate) struct PlaceholderState<'a> {
    config: &'a RedactorConfig,
    counters: EntityCounters,
}

impl<'a> PlaceholderState<'a> {
    pub(crate) fn new(config: &'a RedactorConfig) -> Self {
        Self {
            config,
            counters: EntityCounters::default(),
        }
    }

    pub(crate) fn placeholder_for(&mut self, kind: EntityKind, value: &str) -> String {
        match self.config.strategy_for(kind) {
            MaskStrategy::Counter => self.counters.next(kind),
            // Fixed label: fully anonymous, not reversible or linkable.
            MaskStrategy::Mask => format!("[{}]", kind.as_str()),
            MaskStrategy::Pseudonymize => match self.config.pseudonymization_secret() {
                Some(secret) => hmac_placeholder(kind, secret, value),
                // Asked to pseudonymize but no key available -> safe fallback.
                None => self.counters.next(kind),
            },
        }
    }
}

/// Per-kind incrementing counters for the default `[EMAIL_1]` style output.
#[derive(Debug, Default)]
pub(crate) struct EntityCounters {
    counts: [usize; EntityKind::COUNT],
}

impl EntityCounters {
    fn next(&mut self, kind: EntityKind) -> String {
        let slot = &mut self.counts[kind.index()];
        *slot += 1;
        format!("[{}_{}]", kind.as_str(), slot)
    }
}

fn hmac_placeholder(kind: EntityKind, secret: &[u8], value: &str) -> String {
    let normalized = normalize_for_hmac(kind, value);
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(kind.as_str().as_bytes());
    mac.update(b"|");
    mac.update(normalized.as_bytes());
    let bytes = mac.finalize().into_bytes();

    let mut token = String::with_capacity(HMAC_TOKEN_BYTES * 2);
    for byte in bytes.iter().take(HMAC_TOKEN_BYTES) {
        let _ = write!(token, "{byte:02x}");
    }
    format!("[{}_{}]", kind.as_str(), token)
}

/// Normalise a value so that equivalent representations collapse to the same
/// HMAC input (and therefore the same stable token across documents).
pub(crate) fn normalize_for_hmac(kind: EntityKind, value: &str) -> String {
    match kind {
        EntityKind::Email => value.to_ascii_lowercase(),
        EntityKind::Iban => value
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
        EntityKind::CreditCard => value.chars().filter(|c| c.is_ascii_digit()).collect(),
        EntityKind::Phone => canonical_tr_phone(value),
        EntityKind::IpAddress => value.to_string(),
        EntityKind::TurkishNationalId => value.chars().filter(|c| c.is_ascii_digit()).collect(),
        EntityKind::Custom => value.trim().to_ascii_lowercase(),
        // Passport: uppercase, alphanumerics only (drop any spacing).
        EntityKind::Passport => value
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect(),
        // Address / NER names: lowercase and collapse internal whitespace to one
        // space, so formatting differences collapse to the same stable token.
        EntityKind::Address | EntityKind::Person | EntityKind::Organization => value
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// Collapse the three accepted Turkish-mobile notations (`+90…`, `0…`, bare) to
/// the canonical 10-digit national subscriber form `5XXXXXXXXX`, so the same
/// subscriber always hashes to the same token regardless of how it was written.
fn canonical_tr_phone(value: &str) -> String {
    let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
    match digits.len() {
        12 if digits.starts_with("90") => digits[2..].to_string(),
        11 if digits.starts_with('0') => digits[1..].to_string(),
        _ => digits,
    }
}
