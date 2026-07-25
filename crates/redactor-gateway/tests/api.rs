//! In-process integration tests for the gateway HTTP surface. These drive the
//! router with `tower::ServiceExt::oneshot`, so no socket is bound.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use redactor_core::RedactorConfig;
use redactor_gateway::{build_app, AppState, GatewayConfig};
use serde_json::{json, Value};
use tower::ServiceExt;

fn base_config() -> GatewayConfig {
    GatewayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        redactor_config: RedactorConfig::new(),
        audit_secret: None,
        upstream_base_url: None,
        vault_token: None,
        body_limit_bytes: 64 * 1024,
        request_timeout_secs: 30,
        max_inflight: 512,
    }
}

fn app_with(config: GatewayConfig) -> axum::Router {
    build_app(AppState::from_config(config))
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn body_text(response: axum::response::Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn post(uri: &str, value: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(value.to_string()))
        .unwrap()
}

#[tokio::test]
async fn health_reports_enabled_kinds() {
    let app = app_with(base_config());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    assert_eq!(body["status"], "ok");
    let kinds = body["enabledKinds"].as_array().unwrap();
    assert!(kinds.iter().any(|k| k == "EMAIL"));
    // IP is off by default and must not appear.
    assert!(!kinds.iter().any(|k| k == "IP"));
}

#[tokio::test]
async fn redact_masks_pii_and_returns_counts() {
    let app = app_with(base_config());
    let response = app
        .oneshot(post("/redact", json!({"text": "mail test@example.com"})))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    assert_eq!(body["redactedText"], "mail [EMAIL_1]");
    assert_eq!(body["findingsCount"], 1);
    // counts is pre-seeded for enabled kinds.
    assert_eq!(body["counts"]["EMAIL"], 1);
    assert_eq!(body["counts"]["PHONE"], 0);
    // No raw value leaks into the body.
    assert!(!body_str(&body).contains("test@example.com"));
}

fn body_str(value: &Value) -> String {
    value.to_string()
}

#[tokio::test]
async fn mask_strategy_produces_fixed_label() {
    let mut config = base_config();
    config.redactor_config = RedactorConfig::new().with_strategy(
        redactor_core::EntityKind::Email,
        redactor_core::MaskStrategy::Mask,
    );
    let app = app_with(config);
    let response = app
        .oneshot(post("/redact", json!({"text": "a@b.com and x@y.com"})))
        .await
        .unwrap();
    let body = body_json(response).await;
    // Both e-mails collapse to the same fixed label (no counter, not reversible).
    assert_eq!(body["redactedText"], "[EMAIL] and [EMAIL]");
}

#[tokio::test]
async fn health_reports_per_kind_strategies() {
    let app = app_with(base_config());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = body_json(response).await;
    // Default (no secret) -> counter.
    assert_eq!(body["strategies"]["EMAIL"], "counter");
}

#[tokio::test]
async fn redact_rejects_empty_text() {
    let app = app_with(base_config());
    let response = app
        .oneshot(post("/redact", json!({"text": "   "})))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn include_findings_omits_raw_value() {
    let app = app_with(base_config());
    let response = app
        .oneshot(post(
            "/redact",
            json!({"text": "mail test@example.com", "includeFindings": true}),
        ))
        .await
        .unwrap();
    let body = body_json(response).await;
    let findings = body["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["kind"], "EMAIL");
    assert_eq!(findings[0]["placeholder"], "[EMAIL_1]");
    // The audit finding must not carry the raw value.
    assert!(findings[0].get("value").is_none());
    assert!(findings[0].get("evidence").is_none()); // no audit secret configured
}

#[tokio::test]
async fn evidence_present_when_audit_secret_set() {
    let mut config = base_config();
    config.audit_secret = Some(b"audit-key".to_vec());
    let app = app_with(config);

    let response = app
        .oneshot(post(
            "/redact",
            json!({"text": "mail test@example.com", "includeFindings": true, "includeEvidence": true}),
        ))
        .await
        .unwrap();
    let body = body_json(response).await;
    let evidence = body["findings"][0]["evidence"].as_str().unwrap();
    assert_eq!(evidence.len(), 64); // hex sha256
    assert!(!evidence.contains("example"));
}

#[tokio::test]
async fn disabled_kinds_are_reflected() {
    let mut config = base_config();
    config.redactor_config =
        RedactorConfig::new().with_enabled(redactor_core::EntityKind::Phone, false);
    let app = app_with(config);

    let response = app
        .oneshot(post("/redact", json!({"text": "tel 0532 123 45 67"})))
        .await
        .unwrap();
    let body = body_json(response).await;
    // Phone disabled -> not redacted, and not present in counts.
    assert_eq!(body["redactedText"], "tel 0532 123 45 67");
    assert!(body["counts"].get("PHONE").is_none());
}

#[tokio::test]
async fn batch_redacts_each_text() {
    let app = app_with(base_config());
    let response = app
        .oneshot(post(
            "/redact/batch",
            json!({"texts": ["mail a@b.com", "tel 0532 123 45 67"]}),
        ))
        .await
        .unwrap();
    let body = body_json(response).await;
    let results = body["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["redactedText"], "mail [EMAIL_1]");
    assert_eq!(results[1]["redactedText"], "tel [PHONE_1]");
}

#[tokio::test]
async fn metrics_endpoint_exposes_counters() {
    let app = app_with(base_config());
    // Generate some activity first.
    let _ = app
        .clone()
        .oneshot(post("/redact", json!({"text": "mail test@example.com"})))
        .await
        .unwrap();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let text = body_text(response).await;
    assert!(text.contains("redactor_requests_total"));
    assert!(text.contains("redactor_findings_by_kind{kind=\"EMAIL\"}"));
}

#[tokio::test]
async fn reidentify_requires_vault_and_token() {
    let mut config = base_config();
    config.vault_token = Some("s3cr3t".to_string());
    // The vault is only populated in pseudonymization mode (counter-mode tokens
    // collide across requests, so they are intentionally not reversible).
    config.redactor_config = RedactorConfig::new().with_pseudonymization_secret(b"key".to_vec());
    let app = app_with(config);

    // First redact so the vault records a mapping (vault enabled => x-api-key
    // required).
    let redacted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/redact")
                .header("content-type", "application/json")
                .header("x-api-key", "tester")
                .body(Body::from(
                    json!({"text": "mail test@example.com"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let redacted_body = body_json(redacted).await;
    let placeholder = redacted_body["redactedText"].as_str().unwrap().to_string();

    // Wrong token -> 401.
    let bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/reidentify")
                .header("content-type", "application/json")
                .header("x-api-key", "tester")
                .header("x-vault-token", "wrong")
                .body(Body::from(json!({"text": placeholder.clone()}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // Correct token -> restored value.
    let good = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/reidentify")
                .header("content-type", "application/json")
                .header("x-api-key", "tester")
                .header("x-vault-token", "s3cr3t")
                .body(Body::from(json!({"text": placeholder}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(good.status(), StatusCode::OK);
    let restored = body_json(good).await;
    assert_eq!(restored["text"], "mail test@example.com");
}

#[tokio::test]
async fn vault_enabled_requires_api_key() {
    // F1 regression: when the vault is enabled, a request without x-api-key must
    // be rejected rather than silently folded into a shared anonymous namespace
    // (which let any keyless caller reverse another keyless caller's PII).
    let mut config = base_config();
    config.vault_token = Some("0123456789abcdef0123456789abcdef".to_string());
    config.redactor_config = RedactorConfig::new().with_pseudonymization_secret(b"key".to_vec());
    let app = app_with(config);

    // /redact without x-api-key -> 401.
    let no_key = app
        .clone()
        .oneshot(post("/redact", json!({"text": "mail test@example.com"})))
        .await
        .unwrap();
    assert_eq!(no_key.status(), StatusCode::UNAUTHORIZED);

    // /reidentify without x-api-key -> 401 even with the right vault token.
    let no_key_reid = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/reidentify")
                .header("content-type", "application/json")
                .header("x-vault-token", "0123456789abcdef0123456789abcdef")
                .body(Body::from(json!({"text": "[EMAIL_x]"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_key_reid.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn vault_disabled_allows_missing_api_key() {
    // Without a vault the namespace is never read, so a missing key stays
    // harmless and must NOT be rejected (no regression for the basic use case).
    let app = app_with(base_config());
    let response = app
        .oneshot(post("/redact", json!({"text": "mail test@example.com"})))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn proxy_returns_503_without_upstream() {
    let app = app_with(base_config());
    let response = app
        .oneshot(post(
            "/v1/chat/completions",
            json!({"model": "x", "messages": [{"role": "user", "content": "hi"}]}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn pseudonymization_flag_toggles() {
    let mut config = base_config();
    config.redactor_config = RedactorConfig::new().with_pseudonymization_secret(b"key".to_vec());
    let app = app_with(config);

    let response = app
        .oneshot(post("/redact", json!({"text": "mail test@example.com"})))
        .await
        .unwrap();
    let body = body_json(response).await;
    assert_eq!(body["pseudonymized"], true);
    let redacted = body["redactedText"].as_str().unwrap();
    assert!(redacted.starts_with("mail [EMAIL_"));
    assert!(!redacted.contains("[EMAIL_1]")); // HMAC token, not a counter
}

#[tokio::test]
async fn malformed_json_error_does_not_reflect_pii() {
    // A type-mismatched field carrying PII must not be echoed in the 4xx body
    // (the stock axum Json rejection would embed the serde error Display).
    let app = app_with(base_config());
    let response = app
        .oneshot(post(
            "/redact",
            json!({"text": "hi", "includeFindings": "TCKN 10000000146 leak"}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = body_text(response).await;
    assert!(!text.contains("10000000146"));
    assert_eq!(text, "invalid JSON request body");
}

#[tokio::test]
async fn reidentify_is_scoped_per_caller() {
    // Per-caller vault scoping: a holder of the vault token can only reverse the
    // tokens recorded under THEIR OWN x-api-key namespace, never another caller's.
    let mut config = base_config();
    config.vault_token = Some("0123456789abcdef0123456789abcdef".to_string());
    config.redactor_config = RedactorConfig::new().with_pseudonymization_secret(b"key".to_vec());
    let app = app_with(config);

    // Caller A redacts under api key "caller-A".
    let redacted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/redact")
                .header("content-type", "application/json")
                .header("x-api-key", "caller-A")
                .body(Body::from(
                    json!({"text": "mail a@example.com"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let placeholder = body_json(redacted).await["redactedText"]
        .as_str()
        .unwrap()
        .to_string();

    // Caller B has the vault token but a different api key: must NOT reverse A's token.
    let b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/reidentify")
                .header("content-type", "application/json")
                .header("x-vault-token", "0123456789abcdef0123456789abcdef")
                .header("x-api-key", "caller-B")
                .body(Body::from(json!({"text": placeholder.clone()}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b.status(), StatusCode::OK);
    let b_text = body_json(b).await["text"].as_str().unwrap().to_string();
    assert_eq!(b_text, placeholder); // unchanged
    assert!(!b_text.contains("a@example.com"));

    // Caller A reverses its own token successfully.
    let a = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/reidentify")
                .header("content-type", "application/json")
                .header("x-vault-token", "0123456789abcdef0123456789abcdef")
                .header("x-api-key", "caller-A")
                .body(Body::from(json!({"text": placeholder}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(body_json(a).await["text"], "mail a@example.com");
}

/// Spawn a mock OpenAI-compatible upstream that returns a fixed SSE body, and
/// return its base URL.
async fn spawn_mock_upstream(sse_body: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(
            move || async move { ([("content-type", "text/event-stream")], sse_body) },
        ),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_streams_and_reidentifies_sse() {
    // The upstream echoes our placeholder in a streamed delta; the proxy must
    // re-identify it on the fly and stream the real value back to the caller.
    let sse =
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi [EMAIL_1]\"}}]}\n\ndata: [DONE]\n\n";
    let upstream = spawn_mock_upstream(sse).await;

    let mut config = base_config();
    config.upstream_base_url = Some(upstream);
    let app = app_with(config);

    let response = app
        .oneshot(post(
            "/v1/chat/completions",
            json!({"stream": true, "messages": [{"role": "user", "content": "mail x@y.com"}]}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );

    let body = body_text(response).await;
    // The streamed answer is re-identified for the caller, no placeholder leaks,
    // and the terminating sentinel is preserved.
    assert!(body.contains("x@y.com"), "body was: {body}");
    assert!(!body.contains("[EMAIL_1]"));
    assert!(body.contains("[DONE]"));
}
