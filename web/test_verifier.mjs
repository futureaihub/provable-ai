// Minimal proof-package verifier test.
//
// Verifies the exported package shape that every production path produces:
//   { type: "provable-ai-proof-package", proof: { ledger: [proof, ...] } }
//
// Run:
//   cd web && npm run build && npm test

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const { verifyPackage } = await import("./dist/verifier.js");

const samplePath = path.join(here, "..", "docs", "sample_proof.json");
const original = JSON.parse(fs.readFileSync(samplePath, "utf8"));

// 1. The committed sample package must verify.
const ok = await verifyPackage(original);
assert.equal(ok.valid, true, `sample package must verify: ${JSON.stringify(ok.failure_reason)}`);
assert.equal(ok.chain_intact, true, "sample package chain must be intact");

// 2. Altering one decision field must break verification.
const tampered = structuredClone(original);
tampered.proof.ledger[0].decision.to_state = "denied";
const bad = await verifyPackage(tampered);
assert.equal(bad.valid, false, "tampered package must not verify");
assert.equal(bad.chain_intact, false, "tampered package chain must not be intact");
assert.ok(bad.failure_reason, "tampered package must report a failure reason");

console.log(
  `verifyPackage: sample OK (seq=${ok.sequence_verified}, state=${ok.final_state}, key=${ok.key_id}); ` +
  `tampered rejected (${bad.failure_reason.type})`
);
