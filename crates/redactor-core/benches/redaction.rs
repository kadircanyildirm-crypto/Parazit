//! Throughput benchmarks for the redaction engine.
//!
//! The pitch is "tiny *and* fast, runs locally anywhere" — these benches put a
//! number on the second half. Throughput is reported in bytes/s (criterion
//! prints MiB/s), so the result is directly comparable to the WASM throughput
//! measured by `examples/bench-wasm.mjs` (native vs. WASM on the same input).
//!
//! Three scenarios bracket real usage:
//!   * `mixed_pii_counter` — dense PII, default counter placeholders.
//!   * `mixed_pii_pseudonymized` — same input, HMAC-SHA256 tokens (per-finding hashing folded in).
//!   * `clean_prose` — no PII at all: pure scan cost (every byte inspected, nothing matches).

use std::hint::black_box;
use std::time::Duration;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use redactor_core::{Redactor, RedactorConfig};

/// One realistic Turkish corporate sentence carrying five structured entities
/// (email, TCKN, IBAN, credit card, phone), all validation-passing so each
/// repetition produces real findings rather than rejected candidates.
const PII_UNIT: &str = "Musteri Ahmet Yilmaz, e-posta ahmet.yilmaz@ornek.com.tr, \
TCKN 10000000146, IBAN TR330006100519786457841326 uzerinden odeme yapti; \
kart 4242 4242 4242 4242, irtibat tel +90 532 123 45 67. ";

/// Prose with no PII and no digit runs — the scanners traverse every byte but
/// every candidate is rejected, isolating raw scanning cost.
const CLEAN_UNIT: &str = "Bu motor kurumsal metinleri yerelde tarar ve hassas \
alanlari maskeleyerek disari yalnizca anonim veri birakir. Tasarim bir regex \
motoru kullanmaz; el yazimi, UTF-8 guvenli tarayicilarla calisir ve WASM \
ciktisi kucuk kalir. ";

fn corpus(unit: &str, reps: usize) -> String {
    unit.repeat(reps)
}

fn bench_redaction(c: &mut Criterion) {
    let counter = Redactor::new();
    let pseudo = Redactor::with_config(
        RedactorConfig::new().with_pseudonymization_secret(b"bench-secret".to_vec()),
    );

    // ~12 KB inputs: large enough to dominate per-call fixed costs, small enough
    // to stay cache-resident so we measure the algorithm, not memory bandwidth.
    let mixed = corpus(PII_UNIT, 80);
    let clean = corpus(CLEAN_UNIT, 80);

    let mut group = c.benchmark_group("redact");
    group.sample_size(50);
    group.warm_up_time(Duration::from_millis(500));
    group.measurement_time(Duration::from_secs(2));

    group.throughput(Throughput::Bytes(mixed.len() as u64));
    group.bench_function("mixed_pii_counter", |b| {
        b.iter(|| black_box(counter.redact(black_box(&mixed))));
    });
    group.bench_function("mixed_pii_pseudonymized", |b| {
        b.iter(|| black_box(pseudo.redact(black_box(&mixed))));
    });

    group.throughput(Throughput::Bytes(clean.len() as u64));
    group.bench_function("clean_prose", |b| {
        b.iter(|| black_box(counter.redact(black_box(&clean))));
    });

    group.finish();
}

criterion_group!(benches, bench_redaction);
criterion_main!(benches);
