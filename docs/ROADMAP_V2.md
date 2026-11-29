# Zorynex v2 — Gate Layer Roadmap

Status: planning. Baseline: v1 at commit `9c4eae2` (stable: CI green, fresh-clone quick start passes). Work starts after v1 review.

## Goal

Today Zorynex proves what was *decided*. v2 also proves what was *evaluated before the decision ran*.

Before a decision executes, a Gate evaluates policy and issues a signed ALLOW or DENY artifact. That artifact becomes a normal entry in the same hash chain as the decision proof, so one verification run covers evaluation, execution and outcome.

Positioning sentence (only use once the Gate ships): *prevention and proof as one operation.*

## Non-goals for v2

- No new key management. The Gate reuses the existing `Signer`.
- No change to hashes of existing chains. v1 packages must verify byte-identically.
- No policy-authoring language. v2 evaluates the approved model / agent / policy lists that already exist, plus a rule name and inputs hash.
- No claim that the signer's real-world identity is established. The verifier proves integrity, not who holds the key.

## Milestone 1 — Make the signature mean something

Audit finding: the signature check validates the stored `current_hash`, not a hash recomputed from the payload, so it adds nothing against payload edits. Integrity currently rests on the two hash checks alone.

- Verifier recomputes `current_hash` from the entry, then verifies the Ed25519 signature over those recomputed bytes.
- Rename the check to what it proves: *Signature valid against embedded key*.
- Add a tamper test: change one decision field and confirm both the hash check and the signature check fail.

Gate artifacts depend on this, because a gate verdict is only worth signing if the signature covers its content.

## Milestone 2 — Schema and versioning

- Add `GATE_PROOF_VERSION = "provable-ai-gate-v1"` next to `PROOF_VERSION` in `provable_ai/schema.py`.
- Version the package, not the entry: `schema_version = 2` when the package contains any gate entry; v1 packages stay as they are.
- Gate entry = a normal chain entry with `gate: {effect, policy_version, rule, inputs_hash}` in the `decision` position. `build_hash_payload` keeps its signature, so no existing hash changes.
- Replace strict `type` equality with a version check: unknown versions return `UNSUPPORTED` (exit 2), not `FAIL`.

## Milestone 3 — Engine hook

- In `GovernanceEngine.record_decision`, call the Gate before governance validation.
- DENY: record the signed DENY entry, raise `PolicyViolation`, do not record a decision.
- ALLOW: record the signed ALLOW entry, then continue; the decision entry's `previous_hash` links to the gate entry.
- Gate and decision for one call must be atomic. Both are written or neither is.
  The append path today is read-then-write with no transaction spanning the two:
  `storage.py` reads the tail around line 332 and inserts around line 460, in autocommit,
  so two workers can compute the same next `sequence_id`. v2 must wrap the read, the
  gate/decision insert and the commit in one `BEGIN IMMEDIATE` transaction. The unique
  indexes on `(tenant_id, instance_id, sequence_id)` and `(tenant_id, instance_id,
  current_hash)` remain the final safety net.
- Remove the `except …: pass` blocks around signing and storage in this path. Log and re-raise instead.

## Milestone 4 — Verifiers

- `provable_ai/verifier.py`: `verify_chain` treats gate entries like any other entry.
- `verify/verify_package.py`: add a fifth check for v2 packages only — every decision is preceded by a signed gate ALLOW for the same instance.
- `web/verifier.ts` and the browser verifier mirror the same logic.
- SDKs (`sdk/zorynex.py`, `sdk/zorynex.ts`) pass the new fields through; add a gate endpoint only if the Gate runs server-side.
- Ship one golden v2 fixture in `docs/` that the CLI, Python and browser verifiers all pass.

## Milestone 5 — Docs and wording

- `docs/auditor.md`: explain the gate check and the exact limits of what is proven.
- README and website: change claims only after the Gate ships and its tests pass.
- Keep one verdict vocabulary across the CLI, browser verifier, PDF and homepage terminal. Unified in v1 (commit `10e1178`): all of them say "internally consistent (signer identity unverified)" for a pass and "proof failed verification" for a fail. v2 must extend that vocabulary, not fork it.

## Test plan

- Golden v1 package still verifies byte-identically.
- Golden v2 package passes all five checks.
- v2 package with one gate entry deleted → fails the gate check.
- v2 package with an ALLOW changed to DENY → fails hash and signature.
- Decision recorded with no preceding gate → fails the gate check.
- Unknown `schema_version` → `UNSUPPORTED`, not `FAIL`.
- Every existing `ProofV1` fixture test still passes.

## Risks

| Risk | Mitigation |
|---|---|
| Strict `type` equality breaks old verifiers on v2 packages | Package-level `schema_version`; ship verifier support before the engine emits v2 |
| Gate and decision written non-atomically | Single storage transaction; test with a forced failure between the two writes |
| Browser verifier drifts from the Python verifier | One shared golden fixture, run in CI |
| Marketing outruns the product | No v2 claims on the site until Milestone 4 passes |
| `server/main.py` is 3,229 lines at 38% coverage | Add route tests for `/decision`, `/proof/export`, `/verify-package` before touching the decision path |
| Server is SQLite-only; Gate + decision atomicity is a single SQLite transaction in v2 | Wiring PostgreSQLHardenedStorage into the server is a separate task |
