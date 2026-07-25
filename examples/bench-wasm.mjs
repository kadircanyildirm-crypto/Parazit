// WASM throughput measurement — the "X MiB/s" half of the pitch, measured on
// the actual wasm engine in Node so it is directly comparable to the native
// criterion numbers (cargo bench -p redactor-core) over the same input shape.
//
// Build the nodejs target first:
//   wasm-pack build crates/redactor-wasm --target nodejs --release --out-dir ../../pkg
// Then run:
//   node examples/bench-wasm.mjs
import { NanoRedactor } from "../pkg/redactor_wasm.js";

// Mirror the native bench's PII_UNIT so native vs. WASM compare like-for-like.
const PII_UNIT =
  "Musteri Ahmet Yilmaz, e-posta ahmet.yilmaz@ornek.com.tr, " +
  "TCKN 10000000146, IBAN TR330006100519786457841326 uzerinden odeme yapti; " +
  "kart 4242 4242 4242 4242, irtibat tel +90 532 123 45 67. ";

const corpus = PII_UNIT.repeat(80); // ~12 KB, same as the native bench
const bytes = Buffer.byteLength(corpus, "utf8");

function measure(label, fn) {
  for (let i = 0; i < 100; i++) fn(corpus); // warm up
  const iters = 5000;
  const t0 = performance.now();
  for (let i = 0; i < iters; i++) fn(corpus);
  const secs = (performance.now() - t0) / 1000;
  const mib = (bytes * iters) / (1024 * 1024);
  console.log(
    `${label.padEnd(24)} ${(mib / secs).toFixed(1)} MiB/s  ` +
      `(${iters} iters x ${bytes} bytes in ${secs.toFixed(2)}s)`,
  );
}

const counter = new NanoRedactor();
const pseudo = NanoRedactor.withConfig("bench-secret", [], []);

measure("wasm mixed_pii_counter", (s) => counter.redact_text(s));
measure("wasm mixed_pii_pseudo", (s) => pseudo.redact_text(s));
