// Headless smoke test for the *web* target bundle (the browser code path),
// run in CI and locally. It drives the same JS bindings the playground loads,
// but instantiates the wasm with explicit bytes via `initSync` (no fetch /
// import.meta resolution needed), and asserts the project's core contracts:
//   * structured PII is masked,
//   * the value-free JSON never carries raw PII,
//   * pseudonymization yields a stable token across documents,
//   * an unknown kind throws (fail-closed) — the JsError path that the native
//     test suite cannot exercise.
// Exits non-zero on any failure so CI fails loudly.
//
// Build the web target first:
//   wasm-pack build crates/redactor-wasm --target web --release --out-dir ../../examples/browser/pkg
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { initSync, NanoRedactor } from "./browser/pkg/redactor_wasm.js";

const wasmUrl = new URL("./browser/pkg/redactor_wasm_bg.wasm", import.meta.url);
initSync({ module: readFileSync(fileURLToPath(wasmUrl)) });

const checks = [];
const ok = (name, cond) => {
  checks.push({ name, cond: Boolean(cond) });
};

const sample =
  "Musteri test@example.com, kart 4242 4242 4242 4242, tel +90 532 123 45 67.";

const def = new NanoRedactor();
const redacted = def.redact_text(sample);
const json = def.redact_json(sample);

ok("masks email", redacted.includes("[EMAIL_1]"));
ok("masks credit card", redacted.includes("[CREDIT_CARD_1]"));
ok("masks phone", redacted.includes("[PHONE_1]"));
ok(
  "json is value-free",
  !["test@example.com", "4242 4242 4242 4242", "532 123 45 67"].some((v) =>
    json.includes(v),
  ),
);

const pseudo = NanoRedactor.withConfig("kurum-anahtar", [], []);
const d1 = pseudo.redact_text("ayni musteri test@example.com");
const d2 = pseudo.redact_text("yine o musteri TEST@EXAMPLE.COM");
ok("pseudonym stable across documents", d1.split(" ").pop() === d2.split(" ").pop());

let threw = false;
try {
  NanoRedactor.withConfig(null, ["NOPE"], []);
} catch {
  threw = true;
}
ok("unknown kind throws (fail-closed)", threw);

let failed = 0;
for (const { name, cond } of checks) {
  console.log(`${cond ? "ok  " : "FAIL"}  ${name}`);
  if (!cond) failed++;
}
console.log(failed === 0 ? "RESULT: PASS" : `RESULT: FAIL (${failed})`);
process.exit(failed === 0 ? 0 : 1);
