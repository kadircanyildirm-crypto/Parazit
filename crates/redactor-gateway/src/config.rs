//! Environment-driven gateway configuration.

use std::env;

use redactor_core::{EntityKind, MaskStrategy, RedactorConfig};
use tracing::warn;

/// Fully resolved gateway configuration.
pub struct GatewayConfig {
    pub bind_addr: String,
    pub redactor_config: RedactorConfig,
    pub audit_secret: Option<Vec<u8>>,
    pub upstream_base_url: Option<String>,
    pub vault_token: Option<String>,
    pub body_limit_bytes: usize,
    pub request_timeout_secs: u64,
    /// Maximum number of in-flight requests before the gateway sheds load (503).
    pub max_inflight: usize,
}

/// Read [`GatewayConfig`] from environment variables.
///
/// * `BIND_ADDR` (default `127.0.0.1:8080`)
/// * `PSEUDONYMIZATION_SECRET` — enables deterministic HMAC tokens.
/// * `DISABLED_KINDS` — comma list of kinds to turn off (any of EMAIL, IBAN,
///   TCKN, PHONE, CREDIT_CARD, IP, CUSTOM, PASSPORT, ADDRESS).
/// * `ENABLED_KINDS` — comma list to force on (e.g. `IP` or `ADDRESS`, which are
///   off by default), applied after `DISABLED_KINDS`.
/// * `CUSTOM_TERMS` — comma list of corporate dictionary terms.
/// * `MASK_STRATEGIES` — comma list of `KIND:strategy` (strategy = `counter` |
///   `pseudonymize` | `mask`), e.g. `EMAIL:mask,PHONE:counter`.
/// * `AUDIT_SECRET` — dedicated key for per-finding evidence hashes.
/// * `UPSTREAM_BASE_URL` — enables the `/v1/chat/completions` proxy. Must be
///   `https://` unless `UPSTREAM_ALLOW_INSECURE=1` (loopback dev only).
/// * `VAULT_TOKEN` — enables the `/reidentify` reverse-mapping endpoint. Must be
///   at least 32 bytes of high-entropy random data.
/// * `MAX_BODY_BYTES` (default 1 MiB), `REQUEST_TIMEOUT_SECS` (default 30,
///   clamped to 1..=120), `MAX_INFLIGHT` (default 512, load-shed threshold).
pub fn config_from_env() -> GatewayConfig {
    let mut redactor_config = RedactorConfig::new();

    if let Ok(secret) = env::var("PSEUDONYMIZATION_SECRET") {
        // Fail closed on a set-but-blank secret rather than silently dropping to
        // the weaker counter mode (which would also disable vault reverse-mapping).
        assert!(
            !secret.trim().is_empty(),
            "PSEUDONYMIZATION_SECRET is set but blank; refusing to start in counter mode"
        );
        redactor_config = redactor_config.with_pseudonymization_secret(secret.into_bytes());
    }

    if let Ok(disabled) = env::var("DISABLED_KINDS") {
        for kind in parse_kinds(&disabled) {
            redactor_config = redactor_config.with_enabled(kind, false);
        }
    }

    if let Ok(enabled) = env::var("ENABLED_KINDS") {
        for kind in parse_kinds(&enabled) {
            redactor_config = redactor_config.with_enabled(kind, true);
        }
    }

    if let Ok(terms) = env::var("CUSTOM_TERMS") {
        let terms: Vec<String> = terms
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if !terms.is_empty() {
            redactor_config = redactor_config.with_custom_terms(terms);
        }
    }

    if let Ok(raw) = env::var("MASK_STRATEGIES") {
        for pair in raw.split(',') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            match pair.split_once(':') {
                Some((k, s)) => match (EntityKind::from_tag(k), MaskStrategy::from_tag(s)) {
                    (Some(kind), Some(strategy)) => {
                        redactor_config = redactor_config.with_strategy(kind, strategy);
                    }
                    _ => warn!("ignoring invalid MASK_STRATEGIES entry: {pair}"),
                },
                None => {
                    warn!(
                        "ignoring malformed MASK_STRATEGIES entry (expected KIND:strategy): {pair}"
                    )
                }
            }
        }
    }

    let audit_secret = env::var("AUDIT_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .map(String::into_bytes);

    let upstream_base_url = env::var("UPSTREAM_BASE_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .map(validate_upstream_url);

    let vault_token = env::var("VAULT_TOKEN").ok().filter(|s| !s.is_empty());
    if let Some(token) = &vault_token {
        // The vault token is the SOLE credential gating reverse-mapping of raw
        // PII; refuse a low-entropy value that could be brute-forced.
        assert!(
            token.len() >= 32,
            "VAULT_TOKEN must be at least 32 bytes of high-entropy random data"
        );
    }

    let body_limit_bytes = env::var("MAX_BODY_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1024 * 1024);
    // Clamp to a sane window: 0 would make the inbound TimeoutLayer reject all
    // traffic, and an unbounded value lets a slow upstream tie up resources.
    let request_timeout_secs = env::var("REQUEST_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(|v| v.clamp(1, 120))
        .unwrap_or(30);
    let max_inflight = env::var("MAX_INFLIGHT")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(512);

    GatewayConfig {
        bind_addr: env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string()),
        redactor_config,
        audit_secret,
        upstream_base_url,
        vault_token,
        body_limit_bytes,
        request_timeout_secs,
        max_inflight,
    }
}

/// Reject an upstream URL that is not `https://` so a typo cannot silently
/// downgrade the upstream hop to cleartext (leaking the forwarded `Authorization`
/// credential and any residual context). A loopback `http://` URL is permitted
/// only with an explicit `UPSTREAM_ALLOW_INSECURE=1` opt-in for local dev.
fn validate_upstream_url(url: String) -> String {
    let allow_insecure = env::var("UPSTREAM_ALLOW_INSECURE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let is_https = url.starts_with("https://");
    let is_loopback_http = url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
        || url.starts_with("http://[::1]");
    assert!(
        is_https || (is_loopback_http && allow_insecure),
        "UPSTREAM_BASE_URL must use https:// (set UPSTREAM_ALLOW_INSECURE=1 for a loopback dev override)"
    );
    url
}

/// Parse a comma-separated list of kind tags, warning on unknown entries. Uses
/// the shared [`EntityKind::from_tag`] so every kind (and its aliases) is
/// understood, not just the original four.
fn parse_kinds(raw: &str) -> Vec<EntityKind> {
    let mut kinds = Vec::new();
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        match EntityKind::from_tag(token) {
            Some(kind) => kinds.push(kind),
            None => warn!("ignoring unknown entity kind: {token}"),
        }
    }
    kinds
}
