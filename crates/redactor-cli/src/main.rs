//! `redactor` — a small CLI that pipes text through the Parazit AI Redactor
//! engine. Reads a file or stdin, writes the redacted text (or a value-free
//! JSON audit record) to stdout. Useful for scrubbing a document before pasting
//! it into an AI web UI, or as a step in a local shell pipeline.

use std::{
    error::Error,
    fs,
    io::{self, Read, Write},
    path::PathBuf,
};

use clap::Parser;
use redactor_core::{EntityKind, MaskStrategy, Redactor, RedactorConfig};

/// Redact PII (e-mail, IBAN, TCKN, phone, credit card, IP, passport, address,
/// custom terms) from text before it reaches an LLM or external service.
#[derive(Parser, Debug)]
#[command(name = "redactor", version, about, long_about = None)]
struct Cli {
    /// Input file. Reads from stdin when omitted.
    input: Option<PathBuf>,

    /// Enable deterministic HMAC pseudonymization with this secret (same value
    /// always maps to the same token, enabling cross-document join).
    #[arg(short, long, value_name = "SECRET")]
    pseudonymize: Option<String>,

    /// Comma-separated kinds to disable
    /// (EMAIL,IBAN,TCKN,PHONE,CREDIT_CARD,IP,CUSTOM,PASSPORT,ADDRESS).
    #[arg(long, value_name = "KINDS")]
    disable: Option<String>,

    /// Comma-separated kinds to force on (e.g. IP or ADDRESS, off by default).
    #[arg(long, value_name = "KINDS")]
    enable: Option<String>,

    /// Comma-separated corporate dictionary terms to always redact.
    #[arg(long, value_name = "TERMS")]
    custom_terms: Option<String>,

    /// File with custom dictionary terms, one per line.
    #[arg(long, value_name = "FILE")]
    custom_terms_file: Option<PathBuf>,

    /// Per-kind masking strategy as KIND:STRATEGY (repeatable). STRATEGY is one
    /// of counter, pseudonymize, mask. E.g. --mask EMAIL:mask --mask PHONE:counter.
    #[arg(long, value_name = "KIND:STRATEGY")]
    mask: Vec<String>,

    /// Emit a value-free JSON audit record instead of the redacted text.
    #[arg(long)]
    json: bool,

    /// Include per-finding evidence hashes in JSON output, keyed by this salt.
    /// Implies --json.
    #[arg(long, value_name = "SALT")]
    evidence: Option<String>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    let config = build_config(&cli)?;
    let redactor = Redactor::with_config(config);

    let input = match &cli.input {
        Some(path) => {
            fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?
        }
        None => {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            buf
        }
    };

    // Fail closed on an empty evidence salt: an empty HMAC key produces a
    // keyless, brute-forceable digest that would leak the very PII it hashes.
    if matches!(&cli.evidence, Some(s) if s.is_empty()) {
        return Err(
            "--evidence salt must be non-empty (an empty key yields a forgeable digest)".into(),
        );
    }

    let as_json = cli.json || cli.evidence.is_some();
    let salt = cli.evidence.as_deref().map(str::as_bytes);
    let output = run(&redactor, &input, as_json, salt);

    let mut stdout = io::stdout().lock();
    stdout.write_all(output.as_bytes())?;
    if !output.ends_with('\n') {
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

/// Build the engine config from CLI flags. Returns an error on an unknown kind
/// or unreadable terms file (fail-closed: we never run a half-configured engine).
fn build_config(cli: &Cli) -> Result<RedactorConfig, Box<dyn Error>> {
    let mut config = RedactorConfig::new();

    if let Some(secret) = &cli.pseudonymize {
        // Fail closed on a blank secret rather than silently running in the
        // weaker counter mode the user did not ask for.
        if secret.trim().is_empty() {
            return Err("--pseudonymize secret must not be blank".into());
        }
        config = config.with_pseudonymization_secret(secret.clone().into_bytes());
    }

    if let Some(disable) = &cli.disable {
        for kind in parse_kinds(disable)? {
            config = config.with_enabled(kind, false);
        }
    }
    if let Some(enable) = &cli.enable {
        for kind in parse_kinds(enable)? {
            config = config.with_enabled(kind, true);
        }
    }

    let mut terms: Vec<String> = Vec::new();
    if let Some(raw) = &cli.custom_terms {
        terms.extend(
            raw.split(',')
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
        );
    }
    if let Some(path) = &cli.custom_terms_file {
        let content =
            fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        terms.extend(
            content
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty()),
        );
    }
    if !terms.is_empty() {
        config = config.with_custom_terms(terms);
    }

    for pair in &cli.mask {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (k, s) = pair
            .split_once(':')
            .ok_or_else(|| format!("invalid --mask '{pair}' (expected KIND:STRATEGY)"))?;
        let kind =
            EntityKind::from_tag(k).ok_or_else(|| format!("unknown entity kind in --mask: {k}"))?;
        let strategy = MaskStrategy::from_tag(s)
            .ok_or_else(|| format!("unknown mask strategy in --mask: {s}"))?;
        config = config.with_strategy(kind, strategy);
    }

    Ok(config)
}

/// Parse a comma-separated list of entity-kind tags.
fn parse_kinds(raw: &str) -> Result<Vec<EntityKind>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|tag| EntityKind::from_tag(tag).ok_or_else(|| format!("unknown entity kind: {tag}")))
        .collect()
}

/// Redact `input` and render the requested output form.
fn run(redactor: &Redactor, input: &str, as_json: bool, evidence_salt: Option<&[u8]>) -> String {
    let result = redactor.redact(input);
    if as_json {
        let record = result.audit_record(evidence_salt);
        serde_json::to_string_pretty(&record).expect("audit record serializes")
    } else {
        result.redacted_text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kinds_accepts_all_tags_and_aliases() {
        let kinds = parse_kinds("email, CC ,ip").unwrap();
        assert_eq!(
            kinds,
            vec![
                EntityKind::Email,
                EntityKind::CreditCard,
                EntityKind::IpAddress
            ]
        );
    }

    #[test]
    fn parse_kinds_rejects_unknown() {
        assert!(parse_kinds("EMAIL,BOGUS").is_err());
    }

    #[test]
    fn run_text_mode_redacts() {
        let redactor = Redactor::new();
        let out = run(&redactor, "mail test@example.com", false, None);
        assert_eq!(out, "mail [EMAIL_1]");
    }

    #[test]
    fn run_json_mode_is_value_free() {
        let redactor = Redactor::new();
        let out = run(&redactor, "mail test@example.com", true, Some(b"salt"));
        assert!(out.contains("\"kind\": \"EMAIL\""));
        assert!(out.contains("\"evidence\""));
        // The raw address must not appear anywhere in the audit JSON.
        assert!(!out.contains("test@example.com"));
    }

    #[test]
    fn ip_opt_in_via_enable() {
        let cli = Cli {
            input: None,
            pseudonymize: None,
            disable: None,
            enable: Some("IP".to_string()),
            custom_terms: None,
            custom_terms_file: None,
            json: false,
            evidence: None,
            mask: Vec::new(),
        };
        let config = build_config(&cli).unwrap();
        let redactor = Redactor::with_config(config);
        let out = run(&redactor, "host 8.8.8.8", false, None);
        assert_eq!(out, "host [IP_1]");
    }

    #[test]
    fn mask_flag_sets_per_kind_strategy() {
        let cli = Cli {
            input: None,
            pseudonymize: None,
            disable: None,
            enable: None,
            custom_terms: None,
            custom_terms_file: None,
            json: false,
            evidence: None,
            mask: vec!["EMAIL:mask".to_string()],
        };
        let config = build_config(&cli).unwrap();
        let redactor = Redactor::with_config(config);
        assert_eq!(run(&redactor, "a@b.com", false, None), "[EMAIL]");
        // Bad strategy/kind is rejected (fail-closed config).
        let bad = Cli {
            input: None,
            pseudonymize: None,
            disable: None,
            enable: None,
            custom_terms: None,
            custom_terms_file: None,
            json: false,
            evidence: None,
            mask: vec!["EMAIL:bogus".to_string()],
        };
        assert!(build_config(&bad).is_err());
    }
}
