//! Thin WebAssembly wrapper over `redactor-core`.
//!
//! Designed to run inside a browser extension, edge worker, or Node.js so that
//! sensitive text is anonymised *locally*, before it ever reaches an AI service.
//!
//! Security note: the JSON returned by [`NanoRedactor::redact_json`] is
//! deliberately **value-free** — it contains placeholders and positions but
//! never the raw matched PII, matching the project's "no raw data leaves the
//! boundary" contract. If you need the raw values you already have the original
//! string locally; this wrapper will not hand them back to you.

use redactor_core::{AuditFinding, EntityKind, MaskStrategy, Redactor, RedactorConfig};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct NanoRedactor {
    inner: Redactor,
}

#[wasm_bindgen]
impl NanoRedactor {
    /// A redactor with the default policy (all high-precision kinds on, IP off,
    /// counter placeholders).
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: Redactor::new(),
        }
    }

    /// Build a redactor with an explicit, name-based, fail-closed policy.
    ///
    /// * `pseudonymizationSecret` — when non-empty, switches to deterministic
    ///   HMAC tokens so the same value maps to the same token across documents.
    /// * `disabledKinds` — tags to turn OFF (any of `EMAIL`, `IBAN`, `TCKN`,
    ///   `PHONE`, `CREDIT_CARD`, `IP`, `CUSTOM`, `PASSPORT`, `ADDRESS`). An
    ///   unknown tag throws, so a
    ///   typo can never silently leave a kind enabled (fail-closed); blank tags
    ///   are skipped.
    /// * `customTerms` — corporate-dictionary terms to always redact.
    /// * `maskStrategies` — optional per-kind `KIND:STRATEGY` overrides, where
    ///   STRATEGY is `counter`, `pseudonymize`, or `mask` (a fixed `[EMAIL]`
    ///   label). Omit (or pass `undefined`) for the defaults.
    ///
    /// Identifying kinds by name (instead of positional booleans) makes it
    /// impossible to silently disable the wrong kind by transposing arguments.
    #[wasm_bindgen(js_name = withConfig)]
    pub fn with_config(
        pseudonymization_secret: Option<String>,
        disabled_kinds: Vec<String>,
        custom_terms: Vec<String>,
        mask_strategies: Option<Vec<String>>,
    ) -> Result<NanoRedactor, JsError> {
        let mut config = RedactorConfig::new();

        if let Some(secret) = pseudonymization_secret {
            // Fail closed on a blank secret rather than silently dropping to the
            // weaker counter mode.
            if secret.trim().is_empty() {
                return Err(JsError::new("pseudonymizationSecret must not be blank"));
            }
            config = config.with_pseudonymization_secret(secret.into_bytes());
        }

        let mut unknown = Vec::new();
        for tag in &disabled_kinds {
            match EntityKind::from_tag(tag) {
                Some(kind) => config = config.with_enabled(kind, false),
                None if tag.trim().is_empty() => {}
                None => unknown.push(tag.clone()),
            }
        }
        if !unknown.is_empty() {
            return Err(JsError::new(&format!(
                "unknown entity kind(s): {}",
                unknown.join(", ")
            )));
        }

        if !custom_terms.is_empty() {
            config = config.with_custom_terms(custom_terms);
        }

        // Optional per-kind masking strategies as `KIND:STRATEGY` strings.
        for pair in mask_strategies.unwrap_or_default() {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            let Some((k, s)) = pair.split_once(':') else {
                return Err(JsError::new(&format!(
                    "invalid maskStrategy '{pair}' (expected KIND:STRATEGY)"
                )));
            };
            let Some(kind) = EntityKind::from_tag(k) else {
                return Err(JsError::new(&format!("unknown entity kind: {k}")));
            };
            let Some(strategy) = MaskStrategy::from_tag(s) else {
                return Err(JsError::new(&format!("unknown mask strategy: {s}")));
            };
            config = config.with_strategy(kind, strategy);
        }

        Ok(Self {
            inner: Redactor::with_config(config),
        })
    }

    /// Return only the redacted text.
    pub fn redact_text(&self, input: &str) -> String {
        self.inner.redact(input).redacted_text
    }

    /// Return `{ redactedText, findings: [...] }` as JSON. The findings are
    /// value-free (kind, start, end, placeholder, confidence) — never raw PII.
    pub fn redact_json(&self, input: &str) -> String {
        let result = self.inner.redact(input);
        let findings = result
            .audit_record(None)
            .findings
            .iter()
            .map(audit_finding_to_json)
            .collect::<Vec<_>>()
            .join(",");

        format!(
            "{{\"redactedText\":\"{}\",\"findings\":[{}]}}",
            escape_json(&result.redacted_text),
            findings
        )
    }
}

impl Default for NanoRedactor {
    fn default() -> Self {
        Self::new()
    }
}

fn audit_finding_to_json(finding: &AuditFinding) -> String {
    // `kind` is a fixed uppercase tag and `placeholder` is a bracketed token, so
    // neither carries raw PII; we still escape the placeholder defensively.
    format!(
        "{{\"kind\":\"{}\",\"start\":{},\"end\":{},\"placeholder\":\"{}\",\"confidence\":{}}}",
        finding.kind,
        finding.start,
        finding.end,
        escape_json(&finding.placeholder),
        finding.confidence
    )
}

/// Minimal, allocation-light JSON string escaper. Produces output that is valid
/// JSON *and* safe to embed in `<script>` / JSONP contexts (U+2028/U+2029 are
/// escaped even though strict JSON would allow them raw).
fn escape_json(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);

    for ch in value.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            '\u{2028}' => escaped.push_str("\\u2028"),
            '\u{2029}' => escaped.push_str("\\u2029"),
            // Neutralise the HTML-significant characters so the (valid-JSON)
            // output is also safe to embed directly in a `<script>` block —
            // "</script>" can no longer break out and JSONP callers stay safe.
            '<' => escaped.push_str("\\u003c"),
            '>' => escaped.push_str("\\u003e"),
            '&' => escaped.push_str("\\u0026"),
            ch if ch.is_control() => {
                escaped.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => escaped.push(ch),
        }
    }

    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_text_masks_email() {
        let redactor = NanoRedactor::new();
        assert_eq!(
            redactor.redact_text("mail test@example.com"),
            "mail [EMAIL_1]"
        );
    }

    #[test]
    fn redact_json_is_value_free() {
        let redactor = NanoRedactor::new();
        let json = redactor.redact_json("mail test@example.com, tel 0532 123 45 67");
        // Placeholders present...
        assert!(json.contains("[EMAIL_1]"));
        assert!(json.contains("[PHONE_1]"));
        // ...but no raw PII anywhere.
        assert!(!json.contains("test@example.com"));
        assert!(!json.contains("0532"));
        assert!(!json.contains("\"value\""));
    }

    #[test]
    fn redact_json_is_parseable() {
        // Round-trip through a real JSON parser to prove the hand-rolled output
        // is well-formed even when the input contains quotes/backslashes.
        let redactor = NanoRedactor::new();
        let json = redactor.redact_json("weird \"quote\" and \\ slash, mail a@b.com");
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&json);
        assert!(parsed.is_ok(), "invalid JSON: {json}");
        let value = parsed.unwrap();
        assert!(value["redactedText"].is_string());
        assert!(value["findings"].is_array());
    }

    #[test]
    fn escape_handles_line_separators_and_controls() {
        let escaped = escape_json("a\u{2028}b\u{2029}c\u{0007}d");
        assert!(escaped.contains("\\u2028"));
        assert!(escaped.contains("\\u2029"));
        assert!(escaped.contains("\\u0007"));
    }

    #[test]
    fn escape_neutralizes_html_script_breakout() {
        let escaped = escape_json("</script><x>&");
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('&'));
        assert!(escaped.contains("\\u003c"));
    }

    #[test]
    fn config_disables_kind_by_name() {
        // `JsError` has no Debug impl, so use let-else rather than unwrap/expect.
        let Ok(redactor) =
            NanoRedactor::with_config(None, vec!["PHONE".to_string()], Vec::new(), None)
        else {
            unreachable!("valid config")
        };
        let out = redactor.redact_text("tel 0532 123 45 67 mail a@b.com");
        assert!(out.contains("0532 123 45 67")); // phone disabled
        assert!(out.contains("[EMAIL_1]"));
    }

    #[test]
    fn config_custom_terms() {
        let Ok(redactor) =
            NanoRedactor::with_config(None, Vec::new(), vec!["Project Falcon".to_string()], None)
        else {
            unreachable!("valid config")
        };
        assert_eq!(
            redactor.redact_text("about Project Falcon"),
            "about [CUSTOM_1]"
        );
    }

    #[test]
    fn config_mask_strategy_fixed_label() {
        let Ok(redactor) = NanoRedactor::with_config(
            None,
            Vec::new(),
            Vec::new(),
            Some(vec!["EMAIL:mask".into()]),
        ) else {
            unreachable!("valid config")
        };
        assert_eq!(
            redactor.redact_text("a@b.com and x@y.com"),
            "[EMAIL] and [EMAIL]"
        );
    }

    #[test]
    fn config_accepts_blank_tags() {
        // Blank tags are skipped, not an error. (The unknown-tag *error* path
        // constructs a JsError, which only works under a JS runtime, so it is
        // exercised in wasm, not in this native test.)
        assert!(NanoRedactor::with_config(None, vec!["  ".to_string()], Vec::new(), None).is_ok());
    }
}
