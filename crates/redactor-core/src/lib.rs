//! Parazit AI Redactor core engine.
//!
//! `redactor-core` is a dependency-light, allocation-conscious engine that finds
//! sensitive entities (PII) in free text and replaces them with stable
//! placeholders *before* the text ever leaves the corporate boundary on its way
//! to an LLM / AI service.
//!
//! The crate is deliberately free of heavyweight dependencies (no regex engine)
//! so that it stays tiny when compiled to WebAssembly. Detection is implemented
//! with hand-written, UTF-8-safe byte scanners in [`detectors`].
//!
//! ## Quick start
//!
//! ```
//! use redactor_core::Redactor;
//!
//! let redactor = Redactor::new();
//! let result = redactor.redact("Mail: test@example.com");
//! assert_eq!(result.redacted_text, "Mail: [EMAIL_1]");
//! ```
//!
//! ## Placeholder strategies
//!
//! * **Counter** (default): `[EMAIL_1]`, `[EMAIL_2]` ... fast and simple, but the
//!   same value in two separate documents gets different tokens.
//! * **Pseudonymization** (HMAC-SHA256, see
//!   [`RedactorConfig::with_pseudonymization_secret`]): the same normalized value
//!   always maps to the same token, enabling cross-document join without ever
//!   revealing the identity — as long as the secret stays inside the boundary.

mod audit;
mod detectors;
#[cfg(feature = "ner")]
mod ner;
mod placeholder;

pub use audit::{AuditFinding, AuditRecord};

use std::collections::BTreeMap;

use detectors::Span;
use placeholder::PlaceholderState;

/// A class of sensitive entity the engine can recognise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntityKind {
    /// E-mail address.
    Email,
    /// IBAN bank account number (any ISO 13616 country, checksum-validated).
    Iban,
    /// Turkish national identity number (TCKN, checksum-validated).
    TurkishNationalId,
    /// Phone number (Turkish mobile formats).
    Phone,
    /// Payment card number (Luhn-validated, known brand prefix).
    CreditCard,
    /// IPv4 address.
    IpAddress,
    /// A user-supplied dictionary term (corporate vocabulary).
    Custom,
    /// Passport number (Turkish format: one letter + eight digits).
    Passport,
    /// Street address (Turkish, keyword-anchored; off by default).
    Address,
    /// Person name (NER; requires the `ner` feature; off by default).
    Person,
    /// Organization name (NER; requires the `ner` feature; off by default).
    Organization,
}

impl EntityKind {
    /// Number of distinct [`EntityKind`] variants.
    pub const COUNT: usize = 11;

    /// Every entity kind, in declaration order. Index matches [`EntityKind::index`].
    pub const ALL: [EntityKind; EntityKind::COUNT] = [
        EntityKind::Email,
        EntityKind::Iban,
        EntityKind::TurkishNationalId,
        EntityKind::Phone,
        EntityKind::CreditCard,
        EntityKind::IpAddress,
        EntityKind::Custom,
        EntityKind::Passport,
        EntityKind::Address,
        EntityKind::Person,
        EntityKind::Organization,
    ];

    /// Stable, uppercase tag used in placeholders and audit records.
    pub fn as_str(self) -> &'static str {
        match self {
            EntityKind::Email => "EMAIL",
            EntityKind::Iban => "IBAN",
            EntityKind::TurkishNationalId => "TCKN",
            EntityKind::Phone => "PHONE",
            EntityKind::CreditCard => "CREDIT_CARD",
            EntityKind::IpAddress => "IP",
            EntityKind::Custom => "CUSTOM",
            EntityKind::Passport => "PASSPORT",
            EntityKind::Address => "ADDRESS",
            EntityKind::Person => "PERSON",
            EntityKind::Organization => "ORG",
        }
    }

    /// Parse a kind from its tag (case-insensitive). Accepts a couple of aliases.
    pub fn from_tag(tag: &str) -> Option<EntityKind> {
        match tag.trim().to_ascii_uppercase().as_str() {
            "EMAIL" | "MAIL" => Some(EntityKind::Email),
            "IBAN" => Some(EntityKind::Iban),
            "TCKN" | "TC" => Some(EntityKind::TurkishNationalId),
            "PHONE" | "TEL" | "GSM" => Some(EntityKind::Phone),
            "CREDIT_CARD" | "CREDITCARD" | "CARD" | "CC" => Some(EntityKind::CreditCard),
            "IP" | "IPV4" | "IP_ADDRESS" => Some(EntityKind::IpAddress),
            "CUSTOM" => Some(EntityKind::Custom),
            "PASSPORT" | "PASAPORT" => Some(EntityKind::Passport),
            "ADDRESS" | "ADRES" => Some(EntityKind::Address),
            "PERSON" | "KISI" => Some(EntityKind::Person),
            "ORG" | "ORGANIZATION" | "KURUM" => Some(EntityKind::Organization),
            _ => None,
        }
    }

    /// Position of this kind in [`EntityKind::ALL`].
    pub fn index(self) -> usize {
        match self {
            EntityKind::Email => 0,
            EntityKind::Iban => 1,
            EntityKind::TurkishNationalId => 2,
            EntityKind::Phone => 3,
            EntityKind::CreditCard => 4,
            EntityKind::IpAddress => 5,
            EntityKind::Custom => 6,
            EntityKind::Passport => 7,
            EntityKind::Address => 8,
            EntityKind::Person => 9,
            EntityKind::Organization => 10,
        }
    }

    /// Whether this kind is enabled in a fresh [`RedactorConfig`].
    ///
    /// [`EntityKind::IpAddress`] is off by default because bare dotted-quads
    /// (e.g. software version strings) are ambiguous and would cause false
    /// positives in general prose. Opt in explicitly when you need it.
    pub fn enabled_by_default(self) -> bool {
        // IP (dotted-quads in version strings), Address (keyword-anchored), and
        // the NER kinds (heuristic; need the `ner` feature) are opt-in.
        !matches!(
            self,
            EntityKind::IpAddress
                | EntityKind::Address
                | EntityKind::Person
                | EntityKind::Organization
        )
    }

    /// Tie-break priority when two candidates start at the same offset
    /// (lower wins). More specific, checksum-validated kinds beat looser ones.
    fn priority(self) -> u8 {
        match self {
            EntityKind::CreditCard => 0,
            EntityKind::Iban => 1,
            EntityKind::TurkishNationalId => 2,
            EntityKind::Passport => 2,
            EntityKind::Email => 3,
            EntityKind::IpAddress => 4,
            EntityKind::Phone => 5,
            EntityKind::Custom => 6,
            EntityKind::Address => 7,
            EntityKind::Person => 8,
            EntityKind::Organization => 8,
        }
    }

    /// Detector self-reported confidence (0.0–1.0) for findings of this kind.
    fn default_confidence(self) -> f32 {
        match self {
            EntityKind::Email => 0.97,
            EntityKind::Iban => 0.99,
            EntityKind::TurkishNationalId => 0.99,
            EntityKind::Phone => 0.90,
            EntityKind::CreditCard => 0.98,
            EntityKind::IpAddress => 0.70,
            EntityKind::Custom => 1.0,
            EntityKind::Passport => 0.90,
            EntityKind::Address => 0.60,
            EntityKind::Person => 0.55,
            EntityKind::Organization => 0.55,
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for EntityKind {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

/// How a detected entity is turned into a placeholder. Configurable per kind, so
/// (e.g.) e-mails can be fully masked while phones keep stable pseudonyms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskStrategy {
    /// `[EMAIL_1]`, `[EMAIL_2]` … per-occurrence counter. The default when no
    /// pseudonymization secret is configured.
    Counter,
    /// `[EMAIL_<hmac>]` deterministic token (HMAC-SHA256). The default when a
    /// secret is configured; falls back to [`MaskStrategy::Counter`] if a kind is
    /// set to pseudonymize but no secret is present.
    Pseudonymize,
    /// `[EMAIL]` — a fixed label, fully anonymous: not reversible and not
    /// linkable across occurrences.
    Mask,
}

impl MaskStrategy {
    /// Lowercase tag used in config and the `/health` policy view.
    pub fn as_str(self) -> &'static str {
        match self {
            MaskStrategy::Counter => "counter",
            MaskStrategy::Pseudonymize => "pseudonymize",
            MaskStrategy::Mask => "mask",
        }
    }

    /// Parse a strategy from its tag (case-insensitive), with a couple of aliases.
    pub fn from_tag(tag: &str) -> Option<MaskStrategy> {
        match tag.trim().to_ascii_lowercase().as_str() {
            "counter" | "count" => Some(MaskStrategy::Counter),
            "pseudonymize" | "pseudonym" | "hmac" => Some(MaskStrategy::Pseudonymize),
            "mask" | "fixed" | "label" => Some(MaskStrategy::Mask),
            _ => None,
        }
    }
}

/// A single detected entity, including its raw value.
///
/// `value` holds raw PII and must never leave the corporate boundary. Use
/// [`Finding::audit`] or [`RedactionResult::audit_record`] to obtain a
/// value-free view suitable for logging / metrics.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub kind: EntityKind,
    /// Byte offset (inclusive) into the original input.
    pub start: usize,
    /// Byte offset (exclusive) into the original input.
    pub end: usize,
    /// Raw matched text. Sensitive — do not log or transmit.
    pub value: String,
    /// The placeholder that replaced this value in the redacted text.
    pub placeholder: String,
    /// Detector confidence in `[0.0, 1.0]`.
    pub confidence: f32,
}

impl Finding {
    /// A value-free, optionally evidence-hashed view of this finding.
    ///
    /// When `salt` is `Some` and non-empty, an HMAC-SHA256 digest of the raw
    /// value is included so that redaction can later be *proven* against a known
    /// plaintext without ever having stored the plaintext itself.
    ///
    /// An empty salt is treated as `None`: a zero-length HMAC key degenerates to
    /// an unkeyed, brute-forceable hash of the (small-input-space) PII, so we
    /// refuse to emit one rather than ship a forgeable "evidence" digest.
    pub fn audit(&self, salt: Option<&[u8]>) -> AuditFinding {
        AuditFinding {
            kind: self.kind.as_str(),
            start: self.start,
            end: self.end,
            placeholder: self.placeholder.clone(),
            confidence: self.confidence,
            evidence: salt
                .filter(|s| !s.is_empty())
                .map(|s| audit::evidence_digest(self.kind, s, &self.value)),
        }
    }
}

/// Result of a redaction pass.
#[derive(Debug, Clone, PartialEq)]
pub struct RedactionResult {
    /// The input text with every finding replaced by its placeholder.
    pub redacted_text: String,
    /// All findings, ordered by their position in the input.
    pub findings: Vec<Finding>,
}

impl RedactionResult {
    /// Count of findings grouped by kind tag, e.g. `{"EMAIL": 2, "PHONE": 1}`.
    pub fn counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for finding in &self.findings {
            *counts.entry(finding.kind.as_str()).or_insert(0) += 1;
        }
        counts
    }

    /// A value-free audit record. Pass `salt` to embed per-finding evidence
    /// hashes (see [`Finding::audit`]).
    pub fn audit_record(&self, salt: Option<&[u8]>) -> AuditRecord {
        AuditRecord {
            total: self.findings.len(),
            counts: self
                .counts()
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
            findings: self.findings.iter().map(|f| f.audit(salt)).collect(),
        }
    }
}

/// Immutable policy describing what to detect and how to tokenize it.
#[derive(Clone)]
pub struct RedactorConfig {
    enabled: [bool; EntityKind::COUNT],
    pseudonymization_secret: Option<Vec<u8>>,
    custom_terms: Vec<String>,
    /// Per-kind placeholder strategy override; `None` means "use the default"
    /// (pseudonymize when a secret is set, otherwise counter).
    strategies: [Option<MaskStrategy>; EntityKind::COUNT],
}

// Manual Debug so an accidental `{:?}` (e.g. in a tracing log) can never dump
// the raw pseudonymization secret.
impl std::fmt::Debug for RedactorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedactorConfig")
            .field("enabled", &self.enabled)
            .field(
                "pseudonymization_secret",
                &self.pseudonymization_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("custom_terms", &self.custom_terms.len())
            .field("strategies", &self.strategies)
            .finish()
    }
}

impl Default for RedactorConfig {
    fn default() -> Self {
        let mut enabled = [false; EntityKind::COUNT];
        for kind in EntityKind::ALL {
            enabled[kind.index()] = kind.enabled_by_default();
        }
        Self {
            enabled,
            pseudonymization_secret: None,
            custom_terms: Vec::new(),
            strategies: [None; EntityKind::COUNT],
        }
    }
}

impl RedactorConfig {
    /// A config with the default-enabled kinds and counter-based placeholders.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable or disable a single entity kind.
    pub fn with_enabled(mut self, kind: EntityKind, enabled: bool) -> Self {
        self.enabled[kind.index()] = enabled;
        self
    }

    /// Switch to deterministic HMAC-SHA256 pseudonymization. An empty secret is
    /// treated as "no secret" (counter mode).
    pub fn with_pseudonymization_secret(mut self, secret: impl Into<Vec<u8>>) -> Self {
        let bytes = secret.into();
        self.pseudonymization_secret = if bytes.is_empty() { None } else { Some(bytes) };
        self
    }

    /// Add corporate-dictionary terms that should always be redacted as
    /// [`EntityKind::Custom`]. Matching is case-insensitive and respects word
    /// boundaries. Blank terms are ignored.
    pub fn with_custom_terms<I, S>(mut self, terms: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for term in terms {
            let term = term.into();
            if !term.trim().is_empty() {
                self.custom_terms.push(term);
            }
        }
        self
    }

    /// Override the placeholder [`MaskStrategy`] for a single entity kind.
    /// Without an override, the kind uses the default (pseudonymize when a secret
    /// is configured, otherwise counter).
    pub fn with_strategy(mut self, kind: EntityKind, strategy: MaskStrategy) -> Self {
        self.strategies[kind.index()] = Some(strategy);
        self
    }

    pub fn is_enabled(&self, kind: EntityKind) -> bool {
        self.enabled[kind.index()]
    }

    /// The effective placeholder strategy for `kind`: the per-kind override if
    /// set, otherwise the global default (pseudonymize when a secret is present,
    /// else counter).
    pub fn strategy_for(&self, kind: EntityKind) -> MaskStrategy {
        if let Some(strategy) = self.strategies[kind.index()] {
            return strategy;
        }
        if self.pseudonymization_secret.is_some() {
            MaskStrategy::Pseudonymize
        } else {
            MaskStrategy::Counter
        }
    }

    pub fn has_pseudonymization(&self) -> bool {
        self.pseudonymization_secret.is_some()
    }

    pub fn custom_terms(&self) -> &[String] {
        &self.custom_terms
    }

    /// The raw pseudonymization secret, if configured. Crate-internal so the
    /// placeholder module can build the HMAC without exposing the key publicly.
    pub(crate) fn pseudonymization_secret(&self) -> Option<&[u8]> {
        self.pseudonymization_secret.as_deref()
    }
}

/// The redaction engine. Cheap to clone; safe to share behind an `Arc`.
#[derive(Debug, Clone)]
pub struct Redactor {
    config: RedactorConfig,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::with_config(RedactorConfig::default())
    }
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: RedactorConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &RedactorConfig {
        &self.config
    }

    /// Redact `input`, returning the cleaned text plus the list of findings.
    pub fn redact(&self, input: &str) -> RedactionResult {
        let mut candidates: Vec<Span> = Vec::new();

        if self.config.is_enabled(EntityKind::Email) {
            candidates.extend(detectors::find_emails(input));
        }
        if self.config.is_enabled(EntityKind::Iban) {
            candidates.extend(detectors::find_ibans(input));
        }
        if self.config.is_enabled(EntityKind::TurkishNationalId) {
            candidates.extend(detectors::find_tckns(input));
        }
        if self.config.is_enabled(EntityKind::CreditCard) {
            candidates.extend(detectors::find_credit_cards(input));
        }
        if self.config.is_enabled(EntityKind::Phone) {
            candidates.extend(detectors::find_phones(input));
        }
        if self.config.is_enabled(EntityKind::IpAddress) {
            candidates.extend(detectors::find_ipv4(input));
        }
        if self.config.is_enabled(EntityKind::Custom) && !self.config.custom_terms.is_empty() {
            candidates.extend(detectors::find_custom_terms(
                input,
                &self.config.custom_terms,
            ));
        }
        if self.config.is_enabled(EntityKind::Passport) {
            candidates.extend(detectors::find_passports(input));
        }
        if self.config.is_enabled(EntityKind::Address) {
            candidates.extend(detectors::find_addresses(input));
        }
        #[cfg(feature = "ner")]
        {
            if self.config.is_enabled(EntityKind::Person) {
                candidates.extend(ner::find_persons(input));
            }
            if self.config.is_enabled(EntityKind::Organization) {
                candidates.extend(ner::find_organizations(input));
            }
        }

        // Resolve overlaps: earliest start first; on a tie prefer the more
        // specific kind, then the longer match.
        candidates.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| a.kind.priority().cmp(&b.kind.priority()))
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
        });

        let mut findings: Vec<Finding> = Vec::with_capacity(candidates.len());
        let mut last_end = 0;
        let mut placeholder_state = PlaceholderState::new(&self.config);

        for span in candidates {
            if span.start < last_end {
                // Overlaps an already-accepted finding. If this candidate extends
                // PAST that finding, stretch the accepted finding's redacted
                // region to cover the trailing bytes too: otherwise a
                // lower-priority earlier match (e.g. a Custom term) would leave
                // the tail of a stronger overlapping entity (the rest of an
                // e-mail / IBAN / card) exposed in cleartext while the audit
                // record reported nothing missing. The existing placeholder
                // subsumes the extended region, so no PII byte is emitted.
                if span.end > last_end {
                    if let Some(last) = findings.last_mut() {
                        let value = input[last.start..span.end].to_string();
                        // Recompute the placeholder for the MERGED value: in
                        // pseudonymize mode the token is an HMAC of the value, so
                        // leaving the stale (shorter-value) token here would make
                        // two distinct raw values share one token — collapsing the
                        // vault entry and letting /reidentify return the wrong PII.
                        last.placeholder = placeholder_state.placeholder_for(last.kind, &value);
                        last.end = span.end;
                        last.value = value;
                    }
                    last_end = span.end;
                }
                continue;
            }

            let value = &input[span.start..span.end];
            let placeholder = placeholder_state.placeholder_for(span.kind, value);
            findings.push(Finding {
                kind: span.kind,
                start: span.start,
                end: span.end,
                value: value.to_string(),
                placeholder,
                confidence: span.kind.default_confidence(),
            });
            last_end = span.end;
        }

        let mut redacted_text = String::with_capacity(input.len());
        let mut cursor = 0;
        for finding in &findings {
            redacted_text.push_str(&input[cursor..finding.start]);
            redacted_text.push_str(&finding.placeholder);
            cursor = finding.end;
        }
        redacted_text.push_str(&input[cursor..]);

        RedactionResult {
            redacted_text,
            findings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_structured_sensitive_data() {
        let redactor = Redactor::new();
        let result = redactor.redact(
            "Musteri test@example.com, TCKN 10000000146, IBAN TR330006100519786457841326, tel +90 532 123 45 67.",
        );

        assert_eq!(
            result.redacted_text,
            "Musteri [EMAIL_1], TCKN [TCKN_1], IBAN [IBAN_1], tel [PHONE_1]."
        );
        assert_eq!(result.findings.len(), 4);
    }

    #[test]
    fn ignores_invalid_tckn_and_iban() {
        let redactor = Redactor::new();
        let result = redactor.redact("TCKN 12345678901 ve IBAN TR000000000000000000000000.");

        assert_eq!(
            result.redacted_text,
            "TCKN 12345678901 ve IBAN TR000000000000000000000000."
        );
        assert!(result.findings.is_empty());
    }

    #[test]
    fn policy_can_disable_kinds() {
        let config = RedactorConfig::new()
            .with_enabled(EntityKind::Phone, false)
            .with_enabled(EntityKind::Iban, false);
        let redactor = Redactor::with_config(config);

        let result = redactor.redact(
            "Musteri test@example.com, IBAN TR330006100519786457841326, tel +90 532 123 45 67.",
        );

        assert_eq!(
            result.redacted_text,
            "Musteri [EMAIL_1], IBAN TR330006100519786457841326, tel +90 532 123 45 67."
        );
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].kind, EntityKind::Email);
    }

    #[test]
    fn pseudonymization_is_deterministic_across_calls() {
        let config =
            RedactorConfig::new().with_pseudonymization_secret(b"super-secret-key".to_vec());
        let redactor = Redactor::with_config(config);

        let first = redactor.redact("Mail: Test@Example.COM").redacted_text;
        let second = redactor.redact("Yeniden: test@example.com").redacted_text;

        let token_one = first.trim_start_matches("Mail: ");
        let token_two = second.trim_start_matches("Yeniden: ");

        assert_eq!(token_one, token_two);
        assert!(token_one.starts_with("[EMAIL_"));
    }

    #[test]
    fn pseudonymization_differs_per_value() {
        let config = RedactorConfig::new().with_pseudonymization_secret(b"k".to_vec());
        let redactor = Redactor::with_config(config);

        let a = redactor.redact("alice@example.com").redacted_text;
        let b = redactor.redact("bob@example.com").redacted_text;

        assert_ne!(a, b);
    }

    #[test]
    fn detects_credit_card_and_ignores_invalid() {
        let redactor = Redactor::new();
        // 4242 4242 4242 4242 is a well-known Luhn-valid Visa test number.
        let result = redactor.redact("Kart: 4242 4242 4242 4242 son kullanim.");
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].kind, EntityKind::CreditCard);

        // Same digits but Luhn-invalid -> not a card.
        let invalid = redactor.redact("Kart: 4242 4242 4242 4243 hatali.");
        assert!(invalid.findings.is_empty());
    }

    #[test]
    fn detects_non_turkish_iban() {
        let redactor = Redactor::new();
        // Valid German IBAN (mod-97 checks out).
        let result = redactor.redact("Hesap DE89 3704 0044 0532 0130 00 uzerinden.");
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].kind, EntityKind::Iban);
    }

    #[test]
    fn custom_terms_are_redacted_case_insensitively() {
        let config = RedactorConfig::new().with_custom_terms(["Project Falcon", "Acme"]);
        let redactor = Redactor::with_config(config);

        let result = redactor.redact("project falcon is run by ACME and acmecorp.");
        // "acmecorp" must NOT match (word boundary), "project falcon" + "ACME" do.
        assert_eq!(result.findings.len(), 2);
        assert_eq!(
            result.redacted_text,
            "[CUSTOM_1] is run by [CUSTOM_2] and acmecorp."
        );
    }

    #[test]
    fn ip_is_opt_in() {
        let off = Redactor::new();
        assert!(off.redact("server 192.168.1.1").findings.is_empty());

        let on =
            Redactor::with_config(RedactorConfig::new().with_enabled(EntityKind::IpAddress, true));
        let result = on.redact("server 192.168.1.1 down");
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].kind, EntityKind::IpAddress);
    }

    #[test]
    fn phone_pseudonym_is_format_independent() {
        let config = RedactorConfig::new().with_pseudonymization_secret(b"key".to_vec());
        let redactor = Redactor::with_config(config);

        // Same subscriber, three different notations -> one stable token.
        let a = redactor.redact("0532 123 45 67").redacted_text;
        let b = redactor.redact("+90 532 123 45 67").redacted_text;
        let c = redactor.redact("5321234567").redacted_text;

        assert_eq!(a, b);
        assert_eq!(b, c);
    }

    #[test]
    fn audit_record_has_no_raw_values() {
        let redactor = Redactor::new();
        let result = redactor.redact("Mail test@example.com");
        let record = result.audit_record(Some(b"salt"));

        assert_eq!(record.total, 1);
        assert_eq!(record.counts.get("EMAIL"), Some(&1));
        let finding = &record.findings[0];
        assert_eq!(finding.kind, "EMAIL");
        assert!(finding.evidence.is_some());
        // The evidence digest must not contain the raw address.
        assert!(!finding.evidence.as_ref().unwrap().contains("example"));
    }

    #[test]
    fn overlapping_custom_term_does_not_leak_stronger_entity_tail() {
        // Regression: an earlier-starting Custom term that overlaps a stronger
        // entity used to drop the entity, leaving its tail (domain/TLD) in
        // cleartext. The merged region must now be fully redacted.
        let config = RedactorConfig::new().with_custom_terms(["mail boss"]);
        let redactor = Redactor::with_config(config);
        let result = redactor.redact("mail boss@acme.com");

        assert!(!result.redacted_text.contains('@'));
        assert!(!result.redacted_text.contains("acme"));
        assert!(!result.redacted_text.contains(".com"));
    }

    #[test]
    fn passport_detected_by_default() {
        let r = Redactor::new();
        let out = r.redact("Pasaport U12345678.");
        assert_eq!(out.redacted_text, "Pasaport [PASSPORT_1].");
        assert_eq!(out.findings[0].kind, EntityKind::Passport);
    }

    #[test]
    fn address_is_opt_in() {
        let off = Redactor::new();
        assert!(off.redact("Cadde No: 12").findings.is_empty());

        let on =
            Redactor::with_config(RedactorConfig::new().with_enabled(EntityKind::Address, true));
        let res = on.redact("Cadde No: 12");
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.findings[0].kind, EntityKind::Address);
    }

    #[cfg(feature = "ner")]
    #[test]
    fn ner_person_is_opt_in_and_feature_gated() {
        // Off by default even with the feature compiled in.
        assert!(Redactor::new()
            .redact("Dr. Ahmet Yılmaz geldi")
            .findings
            .is_empty());

        let config = RedactorConfig::new().with_enabled(EntityKind::Person, true);
        let out = Redactor::with_config(config).redact("Dr. Ahmet Yılmaz geldi");
        assert_eq!(out.redacted_text, "Dr. [PERSON_1] geldi");
        assert_eq!(out.findings[0].kind, EntityKind::Person);
    }

    #[test]
    fn per_kind_mask_strategy_overrides_default() {
        // Secret set => default is pseudonymize; override per kind.
        let config = RedactorConfig::new()
            .with_pseudonymization_secret(b"k".to_vec())
            .with_strategy(EntityKind::Email, MaskStrategy::Mask)
            .with_strategy(EntityKind::Phone, MaskStrategy::Counter);
        let r = Redactor::with_config(config);
        let out = r.redact("a@b.com x@y.com, tel 0532 123 45 67, TCKN 10000000146");

        // Both e-mails collapse to the same fixed, unlinkable label.
        assert!(out.redacted_text.contains("[EMAIL] [EMAIL]"));
        // Phone forced to counter even though a secret is configured.
        assert!(out.redacted_text.contains("[PHONE_1]"));
        // TCKN keeps the default (pseudonymize) -> hmac token, not a counter.
        assert!(out.redacted_text.contains("[TCKN_"));
        assert!(!out.redacted_text.contains("[TCKN_1]"));
    }

    #[test]
    fn empty_audit_salt_yields_no_evidence() {
        // An empty salt must NOT produce an unkeyed, brute-forceable digest.
        let redactor = Redactor::new();
        let result = redactor.redact("mail test@example.com");
        let record = result.audit_record(Some(b""));
        assert_eq!(record.findings.len(), 1);
        assert!(record.findings[0].evidence.is_none());
    }
}
