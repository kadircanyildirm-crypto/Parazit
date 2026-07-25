//! HTTP gateway for the Parazit AI Redactor.
//!
//! Exposes the redaction engine over HTTP and adds the gateway-level
//! responsibilities from the architecture doc:
//!
//! * `GET  /health` — liveness + active policy.
//! * `POST /redact` — redact one text; optional value-free findings and salted
//!   evidence hashes.
//! * `POST /redact/batch` — redact many texts in one call.
//! * `POST /reidentify` — token-gated reverse mapping (token vault).
//! * `POST /v1/chat/completions` — OpenAI-compatible upstream proxy that redacts
//!   prompts before forwarding and re-identifies the answer for the caller.
//! * `GET  /metrics` — Prometheus metrics (no raw data).
//!
//! The whole app is built by [`build_app`] so integration tests can drive it
//! in-process without binding a socket.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{header::CONTENT_TYPE, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use redactor_core::{EntityKind, MaskStrategy, Redactor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;
use tower_http::{catch_panic::CatchPanicLayer, timeout::TimeoutLayer};
use tracing::{info, warn};

mod config;
pub use config::{config_from_env, GatewayConfig};

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AppState {
    pub redactor: Arc<Redactor>,
    pub pseudonymization: bool,
    pub audit_secret: Option<Arc<Vec<u8>>>,
    pub upstream_base_url: Option<Arc<String>>,
    pub vault: Option<Arc<Vault>>,
    pub metrics: Arc<Metrics>,
    pub http: reqwest::Client,
    pub request_seq: Arc<AtomicU64>,
    pub body_limit_bytes: usize,
    pub request_timeout_secs: u64,
    /// Load-shedding gate: requests beyond this many in flight get a 503.
    pub concurrency: Arc<Semaphore>,
}

impl AppState {
    /// Build state from a resolved [`GatewayConfig`].
    pub fn from_config(cfg: GatewayConfig) -> Self {
        let pseudonymization = cfg.redactor_config.has_pseudonymization();
        // Bound outbound calls so a black-hole/slow upstream cannot tie up
        // resources; align the read timeout with the inbound request timeout.
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(cfg.request_timeout_secs.max(1)))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        AppState {
            redactor: Arc::new(Redactor::with_config(cfg.redactor_config)),
            pseudonymization,
            audit_secret: cfg.audit_secret.map(Arc::new),
            upstream_base_url: cfg.upstream_base_url.map(Arc::new),
            vault: cfg.vault_token.map(|token| Arc::new(Vault::new(token))),
            metrics: Arc::new(Metrics::default()),
            http,
            request_seq: Arc::new(AtomicU64::new(1)),
            body_limit_bytes: cfg.body_limit_bytes,
            request_timeout_secs: cfg.request_timeout_secs,
            concurrency: Arc::new(Semaphore::new(cfg.max_inflight.max(1))),
        }
    }

    fn next_request_id(&self) -> u64 {
        self.request_seq.fetch_add(1, Ordering::Relaxed)
    }

    fn audit_salt(&self) -> Option<&[u8]> {
        self.audit_secret.as_deref().map(|v| v.as_slice())
    }
}

/// In-memory, token-gated reverse map (placeholder -> raw value). Lives only
/// inside the corporate boundary, exactly as the architecture requires of the
/// token vault.
///
/// The vault is only meaningful when the engine runs in pseudonymization mode,
/// where tokens are stable and globally unique per value; callers populate it
/// only in that mode (see `run_redaction`). It is bounded to avoid unbounded
/// memory growth — once full, new distinct tokens are dropped (existing tokens
/// still resolve).
/// Per-caller namespace: the SHA-256 of the caller's `x-api-key` header, so the
/// raw key is never stored and lookups stay fixed-size.
type CallerNamespace = [u8; 32];

#[derive(Default)]
struct VaultData {
    /// caller namespace -> (placeholder -> raw value)
    map: HashMap<CallerNamespace, HashMap<String, String>>,
    /// Total entries across all namespaces (bounds global memory growth).
    total: usize,
}

pub struct Vault {
    token: String,
    data: Mutex<VaultData>,
}

/// Upper bound on vault entries across all callers (defense against unbounded
/// memory growth).
const MAX_VAULT_ENTRIES: usize = 100_000;

/// Maximum JSON nesting depth the proxy recurses into when redacting a request
/// body. serde_json caps deserialization nesting well below this (128), so it is
/// normally unreachable; it is defence-in-depth against unbounded recursion
/// (stack exhaustion) should that cap ever change.
const MAX_JSON_DEPTH: u32 = 256;

impl Vault {
    fn new(token: String) -> Self {
        Vault {
            token,
            data: Mutex::new(VaultData::default()),
        }
    }

    /// Record a placeholder -> raw value under the SUBMITTING caller's namespace.
    /// A caller can only ever reverse tokens it recorded itself, so a leaked
    /// vault token is no longer a cross-caller de-anonymization oracle.
    fn record(&self, caller: CallerNamespace, placeholder: &str, value: &str) {
        let Ok(mut d) = self.data.lock() else {
            return;
        };
        // Update in place if this caller already holds the token — no new alloc,
        // no change to `total`.
        if let Some(slot) = d
            .map
            .get_mut(&caller)
            .and_then(|ns| ns.get_mut(placeholder))
        {
            *slot = value.to_string();
            return;
        }
        // New entry: enforce the global cap BEFORE materializing the namespace.
        // Otherwise `entry(caller).or_default()` would allocate an empty per-caller
        // map for every fresh `x-api-key` even past the cap (uncounted, never
        // evicted) — an unbounded-memory DoS via random keys. Bounding inserts
        // here also bounds the namespace count (each namespace holds >= 1 entry).
        if d.total >= MAX_VAULT_ENTRIES {
            return;
        }
        d.map
            .entry(caller)
            .or_default()
            .insert(placeholder.to_string(), value.to_string());
        d.total += 1;
    }

    /// Reverse-map placeholders in `text` against ONLY the given caller's
    /// namespace, returning the rewritten text and the count resolved.
    fn reidentify(&self, caller: CallerNamespace, text: &str) -> (String, usize) {
        let Ok(d) = self.data.lock() else {
            return (text.to_string(), 0);
        };
        match d.map.get(&caller) {
            Some(ns) => reidentify_text(text, ns),
            None => (text.to_string(), 0),
        }
    }
}

/// Resolve the caller's vault namespace from the `x-api-key` header, REQUIRING a
/// non-empty key whenever the vault is enabled.
///
/// Folding absent/empty keys into one shared `SHA-256("")` namespace (the old
/// behaviour) silently defeated per-caller scoping: any keyless caller holding
/// the vault token could reverse any other keyless caller's PII. When the vault
/// is off, the namespace is never read, so a missing key is harmless and allowed.
fn require_caller(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<CallerNamespace, (StatusCode, String)> {
    let key = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if state.vault.is_some() && key.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "x-api-key header is required when the vault is enabled".to_string(),
        ));
    }
    Ok(hash_namespace(key))
}

/// SHA-256 the caller key into a fixed-size namespace, so the raw key is never
/// stored and lookups stay constant-size.
fn hash_namespace(key: &str) -> CallerNamespace {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(key.as_bytes());
    let mut ns = [0u8; 32];
    ns.copy_from_slice(&digest);
    ns
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Metrics {
    requests_total: AtomicU64,
    findings_total: AtomicU64,
    per_kind: [AtomicU64; EntityKind::COUNT],
    proxy_requests_total: AtomicU64,
    proxy_errors_total: AtomicU64,
    reidentify_requests_total: AtomicU64,
}

impl Metrics {
    /// Count findings (used by the proxy path, which has no single HTTP-request
    /// notion of its own beyond `proxy_requests_total`).
    fn record_findings_only(&self, findings: &[redactor_core::Finding]) {
        self.findings_total
            .fetch_add(findings.len() as u64, Ordering::Relaxed);
        for finding in findings {
            self.per_kind[finding.kind.index()].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_findings(&self, result: &redactor_core::RedactionResult) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.record_findings_only(&result.findings);
    }

    fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP redactor_requests_total Total redaction requests processed.\n");
        out.push_str("# TYPE redactor_requests_total counter\n");
        out.push_str(&format!(
            "redactor_requests_total {}\n",
            self.requests_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP redactor_findings_total Total entities redacted.\n");
        out.push_str("# TYPE redactor_findings_total counter\n");
        out.push_str(&format!(
            "redactor_findings_total {}\n",
            self.findings_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP redactor_findings_by_kind Entities redacted, by kind.\n");
        out.push_str("# TYPE redactor_findings_by_kind counter\n");
        for kind in EntityKind::ALL {
            out.push_str(&format!(
                "redactor_findings_by_kind{{kind=\"{}\"}} {}\n",
                kind.as_str(),
                self.per_kind[kind.index()].load(Ordering::Relaxed)
            ));
        }
        out.push_str("# HELP redactor_proxy_requests_total Upstream proxy requests.\n");
        out.push_str("# TYPE redactor_proxy_requests_total counter\n");
        out.push_str(&format!(
            "redactor_proxy_requests_total {}\n",
            self.proxy_requests_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP redactor_proxy_errors_total Upstream proxy errors.\n");
        out.push_str("# TYPE redactor_proxy_errors_total counter\n");
        out.push_str(&format!(
            "redactor_proxy_errors_total {}\n",
            self.proxy_errors_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP redactor_reidentify_requests_total Vault reverse-mapping requests.\n");
        out.push_str("# TYPE redactor_reidentify_requests_total counter\n");
        out.push_str(&format!(
            "redactor_reidentify_requests_total {}\n",
            self.reidentify_requests_total.load(Ordering::Relaxed)
        ));
        out
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Build the full application router. Pure function of `state`, so tests can
/// construct it without binding a socket.
pub fn build_app(state: AppState) -> Router {
    let body_limit = state.body_limit_bytes;
    let timeout = Duration::from_secs(state.request_timeout_secs);

    Router::new()
        .route("/health", get(health))
        .route("/redact", post(redact))
        .route("/redact/batch", post(redact_batch))
        .route("/reidentify", post(reidentify))
        .route("/v1/chat/completions", post(proxy_chat))
        .route("/metrics", get(metrics))
        // Innermost: shed load (503) once `max_inflight` requests are in flight
        // so a flood cannot pin every worker.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            concurrency_guard,
        ))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ))
        .layer(DefaultBodyLimit::max(body_limit))
        // Outermost: turn any handler panic into a 500 for that one caller
        // instead of aborting the whole multi-tenant process.
        .layer(CatchPanicLayer::new())
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Extractors & middleware
// ---------------------------------------------------------------------------

/// JSON body extractor that returns a fixed, content-free 400 on any
/// deserialization failure. The stock `axum::Json` rejection embeds the
/// `serde_json` error Display, which can reflect raw request bytes (PII) back to
/// the client and into any 4xx-body logging — defeating the value-free promise.
struct SafeJson<T>(T);

impl<T, S> FromRequest<S> for SafeJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = (StatusCode, &'static str);

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(SafeJson(value)),
            Err(_) => Err((StatusCode::BAD_REQUEST, "invalid JSON request body")),
        }
    }
}

/// Load-shedding gate: hold a permit for the request's duration, or return 503
/// immediately if the gateway is already at `max_inflight`.
async fn concurrency_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    match state.concurrency.clone().try_acquire_owned() {
        Ok(_permit) => next.run(req).await,
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "server at capacity, retry later",
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RedactRequest {
    text: String,
    #[serde(default)]
    include_findings: bool,
    #[serde(default)]
    include_evidence: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RedactResponse {
    redacted_text: String,
    findings_count: usize,
    pseudonymized: bool,
    counts: HashMap<String, usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<Vec<redactor_core::AuditFinding>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchRequest {
    texts: Vec<String>,
    #[serde(default)]
    include_findings: bool,
    #[serde(default)]
    include_evidence: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchResponse {
    results: Vec<RedactResponse>,
}

#[derive(Debug, Deserialize)]
struct ReidentifyRequest {
    text: String,
}

#[derive(Debug, Serialize)]
struct ReidentifyResponse {
    text: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthResponse {
    status: &'static str,
    pseudonymized: bool,
    enabled_kinds: Vec<&'static str>,
    audit_evidence: bool,
    vault_enabled: bool,
    proxy_upstream_configured: bool,
    /// Per-kind placeholder strategy for each enabled kind (policy view).
    strategies: BTreeMap<&'static str, &'static str>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let config = state.redactor.config();
    let enabled_kinds: Vec<&'static str> = EntityKind::ALL
        .into_iter()
        .filter(|kind| config.is_enabled(*kind))
        .map(EntityKind::as_str)
        .collect();
    let strategies = EntityKind::ALL
        .into_iter()
        .filter(|kind| config.is_enabled(*kind))
        .map(|kind| (kind.as_str(), config.strategy_for(kind).as_str()))
        .collect();

    Json(HealthResponse {
        status: "ok",
        pseudonymized: state.pseudonymization,
        enabled_kinds,
        audit_evidence: state.audit_secret.is_some(),
        vault_enabled: state.vault.is_some(),
        proxy_upstream_configured: state.upstream_base_url.is_some(),
        strategies,
    })
}

async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        state.metrics.render_prometheus(),
    )
}

async fn redact(
    State(state): State<AppState>,
    headers: HeaderMap,
    SafeJson(payload): SafeJson<RedactRequest>,
) -> Result<Json<RedactResponse>, (StatusCode, String)> {
    if payload.text.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "text must not be empty".to_string(),
        ));
    }
    let caller = require_caller(&state, &headers)?;
    let response = run_redaction(
        &state,
        &payload.text,
        payload.include_findings,
        payload.include_evidence,
        caller,
    );
    let request_id = state.next_request_id();
    info!(
        target: "audit",
        request_id,
        findings_count = response.findings_count,
        pseudonymized = state.pseudonymization,
        counts = ?response.counts,
        "redact"
    );
    Ok(Json(response))
}

async fn redact_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    SafeJson(payload): SafeJson<BatchRequest>,
) -> Result<Json<BatchResponse>, (StatusCode, String)> {
    if payload.texts.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "texts must not be empty".to_string(),
        ));
    }
    if payload.texts.len() > 256 {
        return Err((
            StatusCode::BAD_REQUEST,
            "at most 256 texts per batch".to_string(),
        ));
    }

    let caller = require_caller(&state, &headers)?;
    let st = state.clone();
    let texts = payload.texts;
    let include_findings = payload.include_findings;
    let include_evidence = payload.include_evidence;
    // Run the (synchronous, CPU-bound) batch off the async runtime so it cannot
    // pin a worker thread and starve other tenants / health checks.
    let results = tokio::task::spawn_blocking(move || {
        texts
            .iter()
            .map(|text| run_redaction(&st, text, include_findings, include_evidence, caller))
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "redaction task failed".to_string(),
        )
    })?;

    let total: usize = results.iter().map(|r| r.findings_count).sum();
    let request_id = state.next_request_id();
    info!(
        target: "audit",
        request_id,
        batch = results.len(),
        findings_count = total,
        pseudonymized = state.pseudonymization,
        "redact_batch"
    );

    Ok(Json(BatchResponse { results }))
}

async fn reidentify(
    State(state): State<AppState>,
    headers: HeaderMap,
    SafeJson(payload): SafeJson<ReidentifyRequest>,
) -> Result<Json<ReidentifyResponse>, (StatusCode, String)> {
    let Some(vault) = state.vault.as_ref() else {
        return Err((StatusCode::NOT_FOUND, "vault is not enabled".to_string()));
    };

    // The vault is enabled, so a caller key is mandatory: reversing is scoped to
    // the submitter's own namespace, and a keyless caller must not fall into the
    // shared anonymous bucket.
    let caller = require_caller(&state, &headers)?;

    let supplied = headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let request_id = state.next_request_id();
    if !constant_time_eq(supplied.as_bytes(), vault.token.as_bytes()) {
        warn!(target: "audit", request_id, "reidentify denied: invalid vault token");
        return Err((StatusCode::UNAUTHORIZED, "invalid vault token".to_string()));
    }

    state
        .metrics
        .reidentify_requests_total
        .fetch_add(1, Ordering::Relaxed);
    // Value-free audit trail: who-reversed-how-many, never the raw values.
    let (text, reversed) = vault.reidentify(caller, &payload.text);
    info!(
        target: "audit",
        request_id,
        placeholders_reversed = reversed,
        "reidentify"
    );

    Ok(Json(ReidentifyResponse { text }))
}

/// OpenAI-compatible upstream proxy: redact the prompt, forward to the upstream,
/// then re-identify the answer for the caller. Fail-closed: if anything in the
/// redaction step fails, nothing is forwarded.
async fn proxy_chat(
    State(state): State<AppState>,
    headers: HeaderMap,
    SafeJson(mut body): SafeJson<Value>,
) -> Result<Response, (StatusCode, String)> {
    let Some(upstream) = state.upstream_base_url.as_ref() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "no upstream configured (set UPSTREAM_BASE_URL)".to_string(),
        ));
    };

    let caller = require_caller(&state, &headers)?;

    if !body.get("messages").map(Value::is_array).unwrap_or(false) {
        return Err((
            StatusCode::BAD_REQUEST,
            "body must contain a 'messages' array".to_string(),
        ));
    }

    let streaming = body.get("stream").and_then(Value::as_bool).unwrap_or(false);

    // Redact every message in place (content, tool/function arguments, every
    // string leaf), collecting a reverse map and counting findings into metrics.
    let map = redact_chat_messages(
        &mut body,
        &state.redactor,
        state.vault.as_deref(),
        Some(&state.metrics),
        caller,
    );

    state
        .metrics
        .proxy_requests_total
        .fetch_add(1, Ordering::Relaxed);
    let request_id = state.next_request_id();
    info!(
        target: "audit",
        request_id,
        redacted_entities = map.len(),
        "proxy_chat"
    );

    let url = format!("{}/v1/chat/completions", upstream.trim_end_matches('/'));
    let mut request = state.http.post(&url).json(&body);
    // Pass the caller's Authorization through rather than custodying a key.
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        request = request.header("authorization", auth);
    }

    let upstream_response = match request.send().await {
        Ok(resp) => resp,
        Err(err) => {
            state
                .metrics
                .proxy_errors_total
                .fetch_add(1, Ordering::Relaxed);
            warn!(target: "audit", timeout = err.is_timeout(), connect = err.is_connect(), "proxy upstream request failed");
            return Err((
                StatusCode::BAD_GATEWAY,
                "upstream request failed".to_string(),
            ));
        }
    };

    let status = upstream_response.status();

    if !status.is_success() {
        // Fail-closed: never re-identify or echo an upstream error body — it may
        // reflect our redacted request and leak raw PII back. Return a generic
        // error carrying only the status. (Checked before reading the body, so an
        // error response is never buffered or streamed.)
        state
            .metrics
            .proxy_errors_total
            .fetch_add(1, Ordering::Relaxed);
        warn!(target: "audit", status = status.as_u16(), "upstream returned non-success");
        return Err((
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            "upstream returned an error".to_string(),
        ));
    }

    if streaming {
        // Stream the SSE answer back, re-identifying each `data:` frame's
        // client-facing fields on the fly. A placeholder token can be split
        // across two content deltas, so a per-stream `carry` holds a trailing
        // partial token until the next frame completes it; any leftover is
        // flushed before `[DONE]` / at end so no answer text is lost.
        let body_limit = state.body_limit_bytes;
        let metrics = state.metrics.clone();
        let sse = async_stream::stream! {
            let mut resp = upstream_response;
            let mut buf: Vec<u8> = Vec::new();
            let mut carry = StreamState::default();
            let mut total = 0usize;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        total += chunk.len();
                        if total > body_limit {
                            metrics.proxy_errors_total.fetch_add(1, Ordering::Relaxed);
                            break; // fail-closed: stop on an oversized stream
                        }
                        buf.extend_from_slice(&chunk);
                        while let Some(pos) = find_double_newline(&buf) {
                            let frame: Vec<u8> = buf.drain(..pos).collect();
                            buf.drain(..2); // consume the "\n\n" boundary
                            let text = String::from_utf8_lossy(&frame);
                            let out = reidentify_sse_frame(&text, &map, &mut carry);
                            yield Ok::<_, std::io::Error>(out.into_bytes());
                        }
                    }
                    Ok(None) => {
                        if !buf.is_empty() {
                            let text = String::from_utf8_lossy(&buf);
                            let out = reidentify_sse_frame(&text, &map, &mut carry);
                            yield Ok(out.into_bytes());
                        }
                        break;
                    }
                    Err(_) => {
                        metrics.proxy_errors_total.fetch_add(1, Ordering::Relaxed);
                        break; // fail-closed: stop streaming on an upstream read error
                    }
                }
            }
            // Flush any held-back partial tokens ONCE, regardless of why the loop
            // ended (clean EOF without [DONE], upstream error, or oversized cap),
            // so a truncated-mid-token answer is never silently dropped. After a
            // [DONE] frame `carry` is already empty, so this emits nothing then.
            if !carry.is_empty() {
                let leftover = carry.flush();
                if !leftover.is_empty() {
                    yield Ok(leftover.into_bytes());
                }
            }
        };
        return Ok((
            [(CONTENT_TYPE, "text/event-stream")],
            Body::from_stream(sse),
        )
            .into_response());
    }

    // Non-streaming: buffer (size-capped), parse, re-identify, return JSON.
    let body_bytes = match read_capped(upstream_response, state.body_limit_bytes).await {
        Ok(bytes) => bytes,
        Err(msg) => {
            state
                .metrics
                .proxy_errors_total
                .fetch_add(1, Ordering::Relaxed);
            warn!(target: "audit", reason = msg, "upstream body read failed");
            return Err((StatusCode::BAD_GATEWAY, msg.to_string()));
        }
    };

    let mut response_json: Value = match serde_json::from_slice(&body_bytes) {
        Ok(value) => value,
        Err(_) => {
            state
                .metrics
                .proxy_errors_total
                .fetch_add(1, Ordering::Relaxed);
            warn!(target: "audit", reason = "non-json", "upstream returned non-JSON body");
            return Err((
                StatusCode::BAD_GATEWAY,
                "upstream returned an unreadable body".to_string(),
            ));
        }
    };

    // Re-identify placeholders ONLY in the client-facing answer fields, so a
    // (possibly prompt-injected) upstream cannot steer raw values into arbitrary
    // metadata fields the caller's pipeline treats as trusted.
    reidentify_response(&mut response_json, &map);
    Ok(Json(response_json).into_response())
}

/// Read a reqwest response body into memory, failing if it exceeds `max` bytes.
async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, &'static str> {
    let mut buf = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > max {
                    return Err("upstream response too large");
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err("upstream read failed"),
        }
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Core helpers (pure, unit-tested)
// ---------------------------------------------------------------------------

fn run_redaction(
    state: &AppState,
    text: &str,
    include_findings: bool,
    include_evidence: bool,
    caller: CallerNamespace,
) -> RedactResponse {
    let result = state.redactor.redact(text);
    state.metrics.record_findings(&result);

    // Only record tokens that are stable and globally unique per value, i.e.
    // genuine Pseudonymize HMAC tokens. A per-kind Mask override collapses every
    // value to one fixed label, and a Counter override restarts `[KIND_1]` each
    // request — vaulting either would let /reidentify return the WRONG value, so
    // they are deliberately left unreversible. (Checking the effective per-kind
    // strategy, not just the global flag, is the fix: the global flag is on as
    // soon as a secret exists, even for kinds overridden to Mask/Counter.)
    if state.pseudonymization {
        if let Some(vault) = state.vault.as_deref() {
            let config = state.redactor.config();
            for finding in &result.findings {
                if matches!(
                    config.strategy_for(finding.kind),
                    MaskStrategy::Pseudonymize
                ) {
                    vault.record(caller, &finding.placeholder, &finding.value);
                }
            }
        }
    }

    // Pre-seed counts so the key set is deterministic for enabled kinds.
    let mut counts: HashMap<String, usize> = EntityKind::ALL
        .into_iter()
        .filter(|kind| state.redactor.config().is_enabled(*kind))
        .map(|kind| (kind.as_str().to_string(), 0usize))
        .collect();
    for finding in &result.findings {
        *counts.entry(finding.kind.as_str().to_string()).or_insert(0) += 1;
    }

    let findings = include_findings.then(|| {
        let salt = if include_evidence {
            state.audit_salt()
        } else {
            None
        };
        result.findings.iter().map(|f| f.audit(salt)).collect()
    });

    RedactResponse {
        redacted_text: result.redacted_text,
        findings_count: result.findings.len(),
        pseudonymized: state.pseudonymization,
        counts,
        findings,
    }
}

/// Redact every string leaf of each message (content, array parts,
/// `tool_calls[].function.arguments`, etc.) in place, returning a placeholder ->
/// raw value reverse map for the whole request.
///
/// Recursing over the entire message — rather than only `content` — is the
/// fail-closed choice: no PII-bearing field can be forwarded upstream
/// unredacted just because it sat in a shape we did not special-case.
fn redact_chat_messages(
    body: &mut Value,
    redactor: &Redactor,
    vault: Option<&Vault>,
    metrics: Option<&Metrics>,
    caller: CallerNamespace,
) -> HashMap<String, String> {
    let mut remap = ProxyRemap::new(redactor, vault, metrics, caller);
    // Redact the ENTIRE request body, not just `messages`: PII commonly rides in
    // top-level fields like `user` (OpenAI end-user id) or tool/function
    // definitions and must never be forwarded to the upstream LLM in cleartext.
    // redact_content only rewrites string leaves, so structural fields
    // (model/stream/temperature) are left intact.
    remap.redact_content(body, 0);
    remap.map
}

/// Request-scoped redaction state for the proxy.
///
/// The engine restarts its counter on every `redact()` call, so in counter mode
/// the same `[EMAIL_1]` token could mean two different addresses across two
/// messages — which would corrupt re-identification. To keep placeholders unique
/// across the whole request, counter mode rebuilds the text with request-global
/// counters here. Pseudonymization mode already yields stable, per-value tokens,
/// so those are used as-is (preserving cross-message joinability).
struct ProxyRemap<'a> {
    redactor: &'a Redactor,
    vault: Option<&'a Vault>,
    metrics: Option<&'a Metrics>,
    caller: CallerNamespace,
    pseudonymized: bool,
    counters: HashMap<&'static str, usize>,
    map: HashMap<String, String>,
}

impl<'a> ProxyRemap<'a> {
    fn new(
        redactor: &'a Redactor,
        vault: Option<&'a Vault>,
        metrics: Option<&'a Metrics>,
        caller: CallerNamespace,
    ) -> Self {
        ProxyRemap {
            redactor,
            vault,
            metrics,
            caller,
            pseudonymized: redactor.config().has_pseudonymization(),
            counters: HashMap::new(),
            map: HashMap::new(),
        }
    }

    /// Recurse into every string leaf so no PII-bearing field is missed.
    fn redact_content(&mut self, content: &mut Value, depth: u32) {
        // Defence in depth against unbounded recursion / stack exhaustion;
        // serde_json's own nesting cap (128) normally trips first.
        if depth > MAX_JSON_DEPTH {
            return;
        }
        match content {
            Value::String(s) => *s = self.redact_string(s),
            Value::Array(items) => {
                for item in items {
                    self.redact_content(item, depth + 1);
                }
            }
            Value::Object(obj) => {
                for value in obj.values_mut() {
                    self.redact_content(value, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn redact_string(&mut self, s: &str) -> String {
        let result = self.redactor.redact(s);
        if let Some(metrics) = self.metrics {
            metrics.record_findings_only(&result.findings);
        }

        // Rebuild the output token-by-token, choosing each token by the finding's
        // EFFECTIVE per-kind strategy — NOT a single global flag. Only a genuine
        // Pseudonymize HMAC token (secret configured) is stable and globally
        // unique per value, so only it may be reused as-is and recorded to the
        // cross-request vault. A Mask override (`[KIND]`) or a Counter override
        // (`[KIND_1]` restarting per `redact()` call) is not injective across
        // calls, so it gets a request-global counter token and is kept OUT of the
        // vault — otherwise two distinct values could collapse to one token and
        // /reidentify would hand back the wrong person's PII.
        let redactor = self.redactor;
        let cfg = redactor.config();
        let mut out = String::with_capacity(s.len());
        let mut cursor = 0;
        for finding in &result.findings {
            out.push_str(&s[cursor..finding.start]);
            let stable = self.pseudonymized
                && matches!(cfg.strategy_for(finding.kind), MaskStrategy::Pseudonymize);
            let token = if stable {
                finding.placeholder.clone()
            } else {
                let kind = finding.kind.as_str();
                let counter = self.counters.entry(kind).or_insert(0);
                *counter += 1;
                format!("[{kind}_{counter}]")
            };
            if stable {
                self.map
                    .entry(token.clone())
                    .or_insert_with(|| finding.value.clone());
                if let Some(vault) = self.vault {
                    vault.record(self.caller, &token, &finding.value);
                }
            } else {
                // Request-scoped token: usable within this request's answer
                // re-identification, but never persisted to the shared vault.
                self.map.insert(token.clone(), finding.value.clone());
            }
            out.push_str(&token);
            cursor = finding.end;
        }
        out.push_str(&s[cursor..]);
        out
    }
}

/// Reverse-map placeholders to raw values in a single left-to-right pass with
/// longest-match-wins at each `[`. Emitted value bytes are never re-examined, so
/// a value that happens to contain a placeholder substring is left intact and
/// the result is independent of HashMap iteration order.
fn reidentify_text(text: &str, map: &HashMap<String, String>) -> (String, usize) {
    if map.is_empty() {
        return (text.to_string(), 0);
    }
    // Tokens look like `[KIND_suffix]` and are short; `]` is a hard delimiter and
    // no key is a prefix of another, so at each `[` we lex the token within a
    // bounded window and do ONE map lookup. This is O(input) and independent of
    // the map size — unlike the previous O(map_len * input) scan, which let a
    // single /reidentify request saturate a CPU core once the vault was filled.
    const MAX_TOKEN_LEN: usize = 80;
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut reversed = 0usize;
    let mut i = 0;
    while i < text.len() {
        if bytes[i] == b'[' {
            let window_end = (i + MAX_TOKEN_LEN).min(text.len());
            if let Some(rel) = text[i..window_end].find(']') {
                let token = &text[i..=i + rel];
                if let Some(value) = map.get(token) {
                    out.push_str(value);
                    reversed += 1;
                    i += rel + 1;
                    continue;
                }
            }
            out.push('[');
            i += 1;
        } else {
            let ch_len = text[i..].chars().next().map_or(1, |c| c.len_utf8());
            out.push_str(&text[i..i + ch_len]);
            i += ch_len;
        }
    }
    (out, reversed)
}

fn reidentify_value(value: &mut Value, map: &HashMap<String, String>) {
    match value {
        Value::String(s) => *s = reidentify_text(s, map).0,
        Value::Array(items) => items.iter_mut().for_each(|v| reidentify_value(v, map)),
        Value::Object(obj) => obj.values_mut().for_each(|v| reidentify_value(v, map)),
        _ => {}
    }
}

/// Re-identify ONLY the client-facing answer fields of an OpenAI-compatible
/// response — `choices[].message.content`, `choices[].delta.content`,
/// `choices[].text`, and `choices[].message.tool_calls[].function.arguments`.
/// Restricting expansion to where the model's answer legitimately lives prevents
/// a (possibly prompt-injected) upstream from steering raw values into arbitrary
/// metadata fields the caller's downstream treats as trusted model output.
fn reidentify_response(value: &mut Value, map: &HashMap<String, String>) {
    if map.is_empty() {
        return;
    }
    let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) else {
        return;
    };
    for choice in choices {
        if let Some(text) = choice.get_mut("text") {
            reidentify_value(text, map);
        }
        for key in ["message", "delta"] {
            let Some(msg) = choice.get_mut(key) else {
                continue;
            };
            if let Some(content) = msg.get_mut("content") {
                reidentify_value(content, map);
            }
            if let Some(tool_calls) = msg.get_mut("tool_calls").and_then(Value::as_array_mut) {
                for call in tool_calls {
                    if let Some(args) = call
                        .get_mut("function")
                        .and_then(|f| f.get_mut("arguments"))
                    {
                        reidentify_value(args, map);
                    }
                }
            }
        }
    }
}

/// Find the byte index of the first `\n\n` (SSE event terminator) in `buf`,
/// returning the position of the first `\n`.
fn find_double_newline(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\n\n")
}

/// Per-stream re-identification carry. A placeholder token may be split across
/// two SSE deltas, so we hold a trailing partial back until its closing `]`
/// arrives. `content` carries plain `delta.content`; `tool_args` carries each
/// tool call's streamed `function.arguments` SEPARATELY, keyed by
/// `(choice index, tool-call index)` — multiple tool calls interleave across
/// frames, so one shared buffer would splice their fragments together.
#[derive(Default)]
struct StreamState {
    content: String,
    tool_args: HashMap<(u64, u64), String>,
}

impl StreamState {
    fn is_empty(&self) -> bool {
        self.content.is_empty() && self.tool_args.values().all(String::is_empty)
    }

    /// Emit any held-back partials as final SSE frames so a truncated-mid-token
    /// answer is never silently dropped. Order is deterministic (content first,
    /// then tool calls by key) so output does not depend on HashMap iteration.
    fn flush(&mut self) -> String {
        let mut out = String::new();
        if !self.content.is_empty() {
            let chunk = serde_json::json!({
                "choices": [{"delta": {"content": std::mem::take(&mut self.content)}}]
            });
            out.push_str(&format!("data: {chunk}\n\n"));
        }
        let mut leftovers: Vec<((u64, u64), String)> = self
            .tool_args
            .drain()
            .filter(|(_, v)| !v.is_empty())
            .collect();
        leftovers.sort_by_key(|(k, _)| *k);
        for ((choice_idx, tool_idx), args) in leftovers {
            let chunk = serde_json::json!({
                "choices": [{
                    "index": choice_idx,
                    "delta": {"tool_calls": [{
                        "index": tool_idx,
                        "function": {"arguments": args}
                    }]}
                }]
            });
            out.push_str(&format!("data: {chunk}\n\n"));
        }
        out
    }
}

/// Re-identify one SSE event frame (text between `\n\n` boundaries) and append a
/// fresh `\n\n`. Only `data:` lines carrying a JSON chunk are rewritten; other
/// lines (`event:`, `id:`, comments) and `[DONE]` pass through. Trailing partial
/// placeholders are carried via `carry`; on `[DONE]` they are flushed first so no
/// answer text is lost.
fn reidentify_sse_frame(
    frame: &str,
    map: &HashMap<String, String>,
    carry: &mut StreamState,
) -> String {
    let mut out = String::with_capacity(frame.len() + 2);
    for (i, line) in frame.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let Some(payload) = line.strip_prefix("data:") else {
            out.push_str(line);
            continue;
        };
        // Trim both ends so a CRLF upstream's `[DONE]\r` is still recognised.
        let trimmed = payload.trim();
        if trimmed == "[DONE]" {
            out.push_str(&carry.flush());
            out.push_str(line);
        } else if let Ok(mut value) = serde_json::from_str::<Value>(trimmed) {
            reidentify_stream_chunk(&mut value, map, carry);
            out.push_str("data: ");
            out.push_str(&value.to_string());
        } else {
            // Not a JSON chunk we recognise; the upstream only ever saw our
            // already-redacted prompt, so passing it through leaks no raw PII.
            out.push_str(line);
        }
    }
    out.push_str("\n\n");
    out
}

/// Re-identify the client-facing streamed fields of one chat-completion chunk:
/// `choices[].delta.content` and `choices[].delta.tool_calls[].function.arguments`,
/// each with its own cross-frame carry so a placeholder split across deltas is
/// still resolved.
fn reidentify_stream_chunk(
    value: &mut Value,
    map: &HashMap<String, String>,
    carry: &mut StreamState,
) {
    let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) else {
        return;
    };
    for (ci, choice) in choices.iter_mut().enumerate() {
        // Prefer the chunk's own `index` field (stable across frames); fall back
        // to array position only when the upstream omits it.
        let choice_idx = choice
            .get("index")
            .and_then(Value::as_u64)
            .unwrap_or(ci as u64);
        let Some(delta) = choice.get_mut("delta") else {
            continue;
        };
        if let Some(Value::String(content)) = delta.get_mut("content") {
            *content = reidentify_stream_content(content, map, &mut carry.content);
        }
        if let Some(tool_calls) = delta.get_mut("tool_calls").and_then(Value::as_array_mut) {
            for (ti, call) in tool_calls.iter_mut().enumerate() {
                let tool_idx = call
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(ti as u64);
                if let Some(Value::String(args)) = call
                    .get_mut("function")
                    .and_then(|f| f.get_mut("arguments"))
                {
                    let buf = carry.tool_args.entry((choice_idx, tool_idx)).or_default();
                    *args = reidentify_stream_content(args, map, buf);
                }
            }
        }
    }
}

/// Re-identify a streamed content fragment, holding back a trailing partial
/// placeholder token (an unclosed `[...`) in `carry` so a token split across two
/// deltas is still resolved once the closing `]` arrives.
fn reidentify_stream_content(
    content: &str,
    map: &HashMap<String, String>,
    carry: &mut String,
) -> String {
    let mut combined = std::mem::take(carry);
    combined.push_str(content);
    let split = safe_split(&combined);
    *carry = combined[split..].to_string();
    reidentify_text(&combined[..split], map).0
}

/// Index up to which `s` is safe to re-identify now: everything before a trailing
/// unclosed `[` (a possible partial token). If the last `[` is already closed (or
/// there is none), the whole string is safe.
///
/// The held-back partial is bounded to the longest possible token: an unclosed
/// `[...` that already exceeds it cannot be a placeholder, so it is emitted rather
/// than buffered. Without this bound a single stray `[` with no later `]` (markdown
/// footnote, code, or an adversarial answer) would make `carry` swallow — and
/// withhold — the entire rest of the stream.
fn safe_split(s: &str) -> usize {
    // Keep in sync with reidentify_text's MAX_TOKEN_LEN window.
    const MAX_PARTIAL: usize = 80;
    match s.rfind('[') {
        Some(p) if !s[p..].contains(']') && s.len() - p <= MAX_PARTIAL => p,
        _ => s.len(),
    }
}

/// Length-independent comparison to avoid leaking the vault token via timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // Hash both inputs to a fixed-size digest first, then constant-time compare
    // the digests, so timing depends on neither the contents NOR the length of
    // the supplied token. (The previous length early-return leaked token length.)
    use sha2::{Digest, Sha256};
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_redactor() -> Redactor {
        Redactor::new()
    }

    #[test]
    fn redact_chat_messages_redacts_string_content() {
        let mut body = json!({
            "model": "gpt-x",
            "messages": [
                {"role": "user", "content": "mail me at test@example.com"}
            ]
        });
        let map = redact_chat_messages(&mut body, &test_redactor(), None, None, [0u8; 32]);
        let content = body["messages"][0]["content"].as_str().unwrap();
        assert!(content.contains("[EMAIL_1]"));
        assert!(!content.contains("test@example.com"));
        assert_eq!(
            map.get("[EMAIL_1]").map(String::as_str),
            Some("test@example.com")
        );
    }

    #[test]
    fn redact_chat_messages_handles_array_parts() {
        let mut body = json!({
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "call 0532 123 45 67"},
                    {"type": "image_url", "image_url": {"url": "http://x"}}
                ]}
            ]
        });
        let map = redact_chat_messages(&mut body, &test_redactor(), None, None, [0u8; 32]);
        let text = body["messages"][0]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("[PHONE_1]"));
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn object_content_is_redacted_fail_closed() {
        // Content that is an object (not the special-cased string/array) must
        // still be redacted, not silently forwarded.
        let mut body = json!({
            "messages": [
                {"role": "user", "content": {"nested": {"deep": "reach me at x@y.com"}}}
            ]
        });
        let map = redact_chat_messages(&mut body, &test_redactor(), None, None, [0u8; 32]);
        let leaf = body["messages"][0]["content"]["nested"]["deep"]
            .as_str()
            .unwrap();
        assert!(leaf.contains("[EMAIL_1]"));
        assert!(!leaf.contains("x@y.com"));
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn counter_mode_tokens_are_unique_across_messages() {
        // Two different emails in two messages must NOT collide on [EMAIL_1].
        let mut body = json!({
            "messages": [
                {"role": "user", "content": "first a@example.com"},
                {"role": "user", "content": "second b@example.com"}
            ]
        });
        let map = redact_chat_messages(&mut body, &test_redactor(), None, None, [0u8; 32]);
        let m0 = body["messages"][0]["content"].as_str().unwrap();
        let m1 = body["messages"][1]["content"].as_str().unwrap();
        assert_eq!(m0, "first [EMAIL_1]");
        assert_eq!(m1, "second [EMAIL_2]");
        // Both distinct values are recoverable.
        assert_eq!(
            map.get("[EMAIL_1]").map(String::as_str),
            Some("a@example.com")
        );
        assert_eq!(
            map.get("[EMAIL_2]").map(String::as_str),
            Some("b@example.com")
        );
    }

    #[test]
    fn proxy_mask_override_under_secret_does_not_collapse_to_one_token() {
        // F2 regression: with a secret set (global pseudonymization on) but EMAIL
        // overridden to Mask, two distinct emails must NOT both become a single
        // reversible token. They get distinct request-scoped counter tokens so
        // re-identification can never hand back the wrong address.
        use redactor_core::{MaskStrategy, RedactorConfig};
        let config = RedactorConfig::new()
            .with_pseudonymization_secret(b"k".to_vec())
            .with_strategy(EntityKind::Email, MaskStrategy::Mask);
        let redactor = Redactor::with_config(config);
        let mut body = json!({
            "messages": [
                {"role": "user", "content": "a@b.com then c@d.com"}
            ]
        });
        let map = redact_chat_messages(&mut body, &redactor, None, None, [0u8; 32]);
        let content = body["messages"][0]["content"].as_str().unwrap();
        // Distinct tokens, not a single collapsed "[EMAIL]".
        assert!(content.contains("[EMAIL_1]"), "content was: {content}");
        assert!(content.contains("[EMAIL_2]"), "content was: {content}");
        assert_eq!(map.get("[EMAIL_1]").map(String::as_str), Some("a@b.com"));
        assert_eq!(map.get("[EMAIL_2]").map(String::as_str), Some("c@d.com"));
    }

    #[test]
    fn whole_body_redacts_top_level_pii_fields() {
        // Regression: only `messages` used to be redacted, leaking PII in
        // sibling fields like OpenAI's `user` straight to the upstream.
        let mut body = json!({
            "model": "gpt-x",
            "user": "alice@example.com",
            "messages": [{"role": "user", "content": "hi"}],
            "metadata": {"ref": "TCKN 10000000146"}
        });
        let map = redact_chat_messages(&mut body, &test_redactor(), None, None, [0u8; 32]);
        assert!(body["user"].as_str().unwrap().contains("[EMAIL_1]"));
        assert!(!body_text_of(&body).contains("alice@example.com"));
        assert!(!body_text_of(&body).contains("10000000146"));
        // Structural fields are untouched.
        assert_eq!(body["model"], "gpt-x");
        assert!(map.len() >= 2);
    }

    fn body_text_of(v: &Value) -> String {
        v.to_string()
    }

    #[test]
    fn reidentify_restores_values() {
        let mut map = HashMap::new();
        map.insert("[EMAIL_1]".to_string(), "test@example.com".to_string());
        let mut value = json!({"choices": [{"message": {"content": "reply to [EMAIL_1] please"}}]});
        reidentify_value(&mut value, &map);
        assert_eq!(
            value["choices"][0]["message"]["content"].as_str().unwrap(),
            "reply to test@example.com please"
        );
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secres"));
        assert!(!constant_time_eq(b"secret", b"sec"));
    }

    #[test]
    fn reidentify_is_order_independent_and_no_reexpansion() {
        // A value that itself contains another placeholder substring must not be
        // re-expanded, regardless of HashMap iteration order. Run many times to
        // exercise different orderings.
        for _ in 0..50 {
            let mut map = HashMap::new();
            map.insert("[CUSTOM_1]".to_string(), "see [EMAIL_1]".to_string());
            map.insert("[EMAIL_1]".to_string(), "x@y.com".to_string());
            let (out, _) = reidentify_text("[CUSTOM_1] and [EMAIL_1]", &map);
            assert_eq!(out, "see [EMAIL_1] and x@y.com");
        }
    }

    #[test]
    fn reidentify_longest_match_wins() {
        let mut map = HashMap::new();
        map.insert("[EMAIL_1]".to_string(), "short".to_string());
        map.insert("[EMAIL_12]".to_string(), "longer".to_string());
        // "[EMAIL_12]" must win over the "[EMAIL_1]" prefix.
        assert_eq!(reidentify_text("x [EMAIL_12] y", &map).0, "x longer y");
    }

    #[test]
    fn safe_split_holds_back_partial_token() {
        assert_eq!(safe_split("abc"), 3);
        assert_eq!(safe_split("a [X] b"), 7); // last '[' is closed -> whole string
        assert_eq!(safe_split("a [X] [EM"), 6); // hold back the partial "[EM"
        assert_eq!(&"a [X] [EM"[..6], "a [X] ");
    }

    #[test]
    fn sse_content_token_split_across_deltas_is_reidentified() {
        let mut map = HashMap::new();
        map.insert("[EMAIL_abc]".to_string(), "x@y.com".to_string());
        let mut carry = String::new();
        // The placeholder is split across two streamed content deltas.
        let a = reidentify_stream_content("see [EMAIL_", &map, &mut carry);
        let b = reidentify_stream_content("abc] now", &map, &mut carry);
        assert_eq!(format!("{a}{b}"), "see x@y.com now");
        assert!(carry.is_empty());
    }

    #[test]
    fn sse_frame_reidentifies_content_and_passes_done() {
        let mut map = HashMap::new();
        map.insert("[EMAIL_1]".to_string(), "x@y.com".to_string());
        let mut carry = StreamState::default();
        let frame = r#"data: {"choices":[{"delta":{"content":"hi [EMAIL_1]"}}]}"#;
        let out = reidentify_sse_frame(frame, &map, &mut carry);
        assert!(out.contains("x@y.com"));
        assert!(!out.contains("[EMAIL_1]"));
        assert!(out.ends_with("\n\n"));

        let done = reidentify_sse_frame("data: [DONE]", &map, &mut carry);
        assert!(done.contains("[DONE]"));
    }

    #[test]
    fn sse_tool_call_arguments_split_across_deltas_are_reidentified() {
        // F7 regression: a placeholder split across two streamed tool-call
        // argument fragments must be re-identified (previously the args path had
        // no carry, so the client saw a raw/un-restored token).
        let mut map = HashMap::new();
        map.insert("[EMAIL_abc]".to_string(), "x@y.com".to_string());
        let mut carry = StreamState::default();
        let f1 = r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"to\":\"[EMAIL_"}}]}}]}"#;
        let f2 = r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"abc]\"}"}}]}}]}"#;
        let out1 = reidentify_sse_frame(f1, &map, &mut carry);
        let out2 = reidentify_sse_frame(f2, &map, &mut carry);
        let combined = format!("{out1}{out2}");
        assert!(combined.contains("x@y.com"), "combined was: {combined}");
        assert!(!combined.contains("[EMAIL_"));
    }

    #[test]
    fn safe_split_bounds_unclosed_bracket() {
        // An unclosed '[' longer than the max token length is emitted, not held,
        // so a stray '[' cannot make carry swallow the rest of the stream.
        let long_tail = format!("[{}", "x".repeat(200));
        assert_eq!(safe_split(&long_tail), long_tail.len());
        // A short unclosed '[' is still held back for the next delta.
        assert_eq!(safe_split("ok [EM"), 3);
    }
}
