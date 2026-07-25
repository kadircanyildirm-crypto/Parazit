// Node.js demo for the Parazit AI Redactor WASM build.
//
// Build first:
//   wasm-pack build crates/redactor-wasm --target nodejs --release --out-dir ../../pkg
// Then run:
//   node examples/node-demo.mjs

import { NanoRedactor } from "../pkg/redactor_wasm.js";

const input =
  "Musteri test@example.com, TCKN 10000000146, IBAN TR330006100519786457841326, " +
  "kart 4242 4242 4242 4242, tel +90 532 123 45 67.";

console.log("== Default (counter) mode ==");
const def = new NanoRedactor();
console.log(def.redact_text(input));
console.log(def.redact_json(input)); // value-free findings (no raw PII)

console.log("\n== Pseudonymization mode (stable cross-document tokens) ==");
const pseudo = NanoRedactor.withConfig("kurum-gizli-anahtar", [], []);
console.log("doc1:", pseudo.redact_text("ayni musteri test@example.com"));
console.log("doc2:", pseudo.redact_text("yine o musteri TEST@EXAMPLE.COM"));
// Both documents yield the SAME [EMAIL_...] token -> joinable, identity hidden.

console.log("\n== Policy: disable PHONE, add a corporate dictionary term ==");
const policy = NanoRedactor.withConfig(null, ["PHONE"], ["Proje Falcon"]);
console.log(policy.redact_text("Proje Falcon ekibi, tel +90 532 123 45 67"));
