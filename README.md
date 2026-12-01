# Zorynex — Provable AI

**Tamper-evident, independently verifiable proof for every AI decision.**

[![CI](https://github.com/futureaihub/provable-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/futureaihub/provable-ai/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Source--Available-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://python.org)
[![Live verifier](https://img.shields.io/badge/verifier-verify.zorynex.co-brightgreen)](https://verify.zorynex.co/?demo=true)

Zorynex records each AI decision as an Ed25519-signed, SHA-256 hash-chained proof artifact. An auditor receives one JSON file and verifies it on their own machine, with no call to your API and no access to your database.

**What verification proves, and what it does not.** A passing check shows the package is internally consistent and unaltered since it was signed. It does not, by itself, show *who* signed it: the public key travels inside the package, so a forged package can be re-signed with an attacker's own key. Confirm the signer's key fingerprint out of band.

---

## Try it in 60 seconds (nothing to install)

| | Link |
|---|---|
| Live verifier with a built-in sample proof | <https://verify.zorynex.co/?demo=true> |
| Live verifier (drop in your own package) | <https://verify.zorynex.co> |
| Sample proof package | [`docs/sample_proof.json`](docs/sample_proof.json) |
| Product site | <https://zorynex.co> |

In the live verifier, load the sample, confirm all four checks pass, then change one value in the JSON and watch verification fail.

---

## Quick start (run it locally)

```bash
git clone https://github.com/futureaihub/provable-ai
cd provable-ai
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

python bootstrap.py --start     # generates keys, initialises the DB, starts the server
```

> **About the `127.0.0.1` links.** The URLs below point at the server running on *your* machine. They only work after `bootstrap.py --start` (or `uvicorn`) is running, and they will not open from GitHub. They are written as code on purpose.

| Page | URL (while the server is running) |
|---|---|
| Quickstart guide | `http://127.0.0.1:8000/quickstart` |
| Swagger UI | `http://127.0.0.1:8000/docs` |
| ReDoc | `http://127.0.0.1:8000/redoc` |
| Browser verifier | `http://127.0.0.1:8000/verify-ui` |

First proof: open Swagger UI, click **Authorize**, enter `dev-key` as `X-API-Key`, then run `POST /demo/bootstrap`. To restart later: `source .env && uvicorn server.main:app --reload`.

`dev-key` is a local development key. Set your own `ZORYNEX_API_KEYS` before any deployment.

---

## How it works

```
POST /decision           record a decision: signed and hash-chained
GET  /proof/export/{id}  export a self-contained proof package (?inline=true)
POST /verify-package     4 cryptographic checks on the package
/verify-ui               auditor drops the file in and sees pass or fail
```

- **Signs every decision** with Ed25519; any change to a signed entry is detectable.
- **Hash-chains decisions** so the full sequence of events is provable.
- **Hashes sensitive inputs**; the proof stores input hashes, not raw values, and the hashes stay auditable.
- **Enforces governance**: only approved models, agents and policies can write decisions.
- **Verifies offline** with zero access to your infrastructure.
- **Optionally anchors externally** with RFC 3161 timestamps from FreeTSA.

---

## Verification

Three ways, same checks:

**Browser (auditors, no code):** <https://verify.zorynex.co>, or `/verify-ui` on a local server. Drop in a package and download a PDF report.

**CLI (engineers):**

```bash
pip install pynacl                       # the only dependency of the standalone verifier
python verify/verify_package.py proof.json
```

```
✓ [PASS]  Package structure valid
✓ [PASS]  Package untampered
✓ [PASS]  Chain valid
✓ [PASS]  Signature valid against embedded key
✓  VERDICT: PACKAGE IS INTERNALLY CONSISTENT (signer identity unverified)
```

| Exit code | Meaning |
|---|---|
| 0 | Package is internally consistent |
| 1 | Verification failed (tamper or structural failure) |
| 2 | Dependency or usage error, for example PyNaCl is missing |

**API (integrations):**

```bash
curl -X POST http://127.0.0.1:8000/verify-package \
  -H "X-API-Key: dev-key" -H "Content-Type: application/json" -d @proof.json
```

### Proof identity (`proof_fingerprint`)

Every package carries a deterministic identity that anyone can recompute:

```
proof_fingerprint = SHA256(instance_root + ":" + chain_length)
```

```python
import hashlib, json

pkg = json.load(open("proof.json"))
expected = hashlib.sha256(
    f'{pkg["proof"]["instance_root"]}:{pkg["chain_length"]}'.encode()
).hexdigest()
assert expected == pkg["proof_fingerprint"], "fingerprint mismatch"
```

This confirms *which* proof you hold. It is separate from the signature and hash checks, which confirm integrity.

---

## Record a decision

Simple mode needs four fields; governance auto-resolves from your approved lists:

```bash
curl -X POST http://127.0.0.1:8000/decision \
  -H "X-API-Key: dev-key" -H "Content-Type: application/json" \
  -d '{"instance_id":"loan-9284","from_state":"received","to_state":"approved","raw_inputs":{"credit_score":"742"}}'
```

### Python SDK — no dependencies

```python
from sdk.zorynex import ZorynexClient

client = ZorynexClient(base_url="http://127.0.0.1:8000", api_key="dev-key")
client.bootstrap()                                   # seed a demo environment
client.record_decision(instance_id="loan-9284", from_state="received",
                       to_state="approved", raw_inputs={"credit_score": "742"})
package = client.export_proof("loan-9284")
print(client.verify_package(package)["verified"])    # True
```

A TypeScript client is in `sdk/zorynex.ts`, and a Postman collection in `sdk/zorynex.postman_collection.json` (38 requests in 7 folders).

### CLI

`cli.py` records, exports and verifies against the local database:

```bash
python cli.py info                                   # configuration and key ID

python cli.py governance approve-model credit-model-v3.1
python cli.py governance approve-agent underwriter-v1.0
python cli.py governance approve-policy credit-policy-v2

python cli.py record --instance loan-9284 --from received --to approved \
  --model credit-model-v3.1 --agent underwriter-v1.0 --policy credit-policy-v2
python cli.py export --instance loan-9284 --out proof.json
python cli.py verify proof.json
```

`record` only accepts a model, agent and policy that governance has approved, so the `approve-*` calls come first. `python cli.py server` starts the API instead.

---

## API at a glance

| Endpoint | Purpose |
|---|---|
| `POST /demo/bootstrap` | Seed a complete demo environment |
| `POST /decision` | Record a decision (simple or full mode) |
| `GET /proof/export/{id}?inline=true` | Export a verifiable package |
| `GET /proof/export/{id}` | Manifest only; carries no ledger and is not verifiable (see [error codes](docs/error_codes.md)) |
| `POST /verify-package` | Verify a package |
| `POST /protocol/compile` | Define workflow states and transitions |
| `POST /governance/model` | Approve a model version |
| `POST /instance/create` | Create a workflow instance |
| `GET /proof/{id}` · `GET /chain/{id}` | Retrieve a proof or a full chain |
| `GET /audit/compliance` | Compliance evidence pack |
| `GET /health` | Liveness probe |

Full reference: `/docs` and `/redoc` on a running server.

---

## Deployment

```bash
docker compose -f docker-compose.sqlite.yml up   # dev, SQLite, zero config
docker compose up --build                         # API + PostgreSQL services
```

The API reads and writes SQLite today (see Configuration), so the PostgreSQL service in the second command is provisioned but not yet used by the app.

### Configuration

`python bootstrap.py` generates the required values and writes `.env`.

| Variable | Required | Default | Description |
|---|---|---|---|
| `ZORYNEX_SIGNING_KEY` | Yes | generated by bootstrap | 64-char hex Ed25519 private key |
| `ZORYNEX_API_KEYS` | In production | `dev-key:admin` | `key:role,key:role` |
| `ZORYNEX_WEBHOOK_SECRET` | In production | generated by bootstrap | HMAC secret |
| `ZORYNEX_DB_PATH` | No | `provable_ai.db` | SQLite path |
| `DATABASE_URL` | PostgreSQL | none | PostgreSQL connection string, read by `provable_ai/database.py` |
| `ZORYNEX_BACKEND` | No | `sqlite` | Set in the compose files; the server's `get_storage()` returns SQLite regardless |
| `ZORYNEX_REQUIRE_TENANT` | No | `false` | Enforce `X-Tenant-Id` |
| `ZORYNEX_ANCHOR_RFC3161` | No | `false` | Enable FreeTSA timestamps |

Two different names appear in the code. The application reads `DATABASE_URL` (`provable_ai/database.py`, `provable_ai/postgres_storage.py`). `ZORYNEX_DATABASE_URL` is the test-only DSN in `tests/conftest.py` and is not read by the server.

The server currently serves from SQLite: `get_storage()` in `server/main.py` returns `SQLiteStorage` and does not branch on `ZORYNEX_BACKEND` or `DATABASE_URL`. `PostgreSQLHardenedStorage` exists in the library and can be used directly, but the FastAPI app does not construct it.

---

## Architecture

```
GovernanceEngine
├── SQLiteStorage / PostgreSQLHardenedStorage   append-only proof ledger
├── EnvSigner / KmsSigner / FailoverSigner      Ed25519 signing
└── Verifier                                    offline chain verification

FastAPI server (admin / auditor / system roles)
├── quickstart   demo bootstrap, decisions, export and verify
├── configure    protocols, governance, instances
├── verify       proof retrieval, chains, package verification
├── audit        compliance exports, anchoring, key registry
└── monitor      health, metrics, drift detection
```

```
provable_ai/   core library: engine, storage, signer, verifier, audit
server/        FastAPI application: 34 documented endpoints, 7 tag groups
sdk/           Python and TypeScript clients, Postman collection
verify/        standalone verifier scripts (no Zorynex dependency)
web/           browser verifier source
docs/          guides, sample proof, GitHub Pages verifier
tests/         pytest suite (locust benchmarks run separately)
migrations/    Alembic PostgreSQL migrations
examples/      end-to-end loan decisioning example
```

---

## Tests

CI runs on every push: <https://github.com/futureaihub/provable-ai/actions>.

```bash
pytest tests/ -q              # full suite (locust tests deselected)
pytest tests/ -q -m locust    # benchmark smoke tests, run separately
```

Run `pytest tests/ -q`. The current result is on the CI badge above.

Some tests in `tests/test_phase2.py` need a live PostgreSQL matching the DSN in `tests/conftest.py`; without one they are skipped, not failed. One further test needs `boto3`.

---

## Regulatory context

Zorynex produces evidence that supports these obligations. It is tooling, not legal advice, and does not by itself make a system compliant.

| Framework | Evidence Zorynex provides |
|---|---|
| SR 11-7 | Model and policy versions captured at decision time |
| EU AI Act Art. 9 | Governance check: unapproved versions cannot write decisions |
| EU AI Act Art. 13 | Signed decision chain, verifiable offline |
| CFPB adverse action | `reason_code`, `feature_contributions`, `threshold_used` stored in the proof |
| GDPR Art. 17 | Raw inputs are not stored in the ledger, only hashes |

---

## Security model

- **Tamper-evident, not tamper-proof.** It detects modification; it cannot prevent it.
- **Verifiable, not trustless.** The signing key lives inside your control boundary, and signer identity needs out-of-band confirmation.
- **Key management is your responsibility.** See [SECURITY.md](SECURITY.md).

## Known limitations

- The signature check validates the stored `current_hash`, not a hash recomputed from the payload, so integrity currently rests on the two hash checks. A fix is planned in the roadmap.
- A default dev API key exists for local use; set a real key before any deployment.
- `server/main.py` is large (about 3,200 lines) and is the least-covered module in the project; coverage is concentrated in the `provable_ai` package, the storage layer and the API tests.
- `Engine` is a compatibility facade used by tests; `GovernanceEngine` is the production path.
- `helm lint` and a full Docker runtime run have not been verified.
- `docker-compose.yml` PostgreSQL credentials differ from the test DSN in `tests/conftest.py`.
- The SQLite storage path is single-writer; run one worker. Concurrent writes to the same
  instance can collide; the chain stays valid, and a collision is rejected rather than forked.
- The FastAPI server uses SQLite storage only (`get_storage()` in `server/main.py`).
  `PostgreSQLHardenedStorage` exists in the library and has tests, but is not wired into the
  server, so the PostgreSQL service in `docker-compose` is provisioned and unused by the API.

## Roadmap

[v2 Gate layer roadmap](docs/ROADMAP_V2.md): signed policy evaluation before execution, bound into the same hash chain.

---

## License and contact

Source-available for evaluation. Production use requires a commercial licence: **hanif@zorynex.co**, subject "Commercial Licence Enquiry". See [LICENSE](LICENSE).

[Developer guide](docs/dev.md) · [Auditor guide](docs/auditor.md) · [CRO overview](docs/cro.md) · [Integration](docs/integration.md) · [Security](SECURITY.md)
