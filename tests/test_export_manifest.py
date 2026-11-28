"""
Export manifest — validity must not be claimed without a ledger.

`GET /proof/export/{instance_id}` returns metadata only unless `?inline=true`
is set. The manifest carries no ledger, so no verification ran and it must not
report `"valid": true`. It used to default the flag to true, which meant a
reviewer's first move — export, then drag the result into the verifier — was
told the artifact was valid and then failed to verify.

Run: pytest tests/test_export_manifest.py -v
"""

from __future__ import annotations

import os
import sys

import pytest
from fastapi.testclient import TestClient

ADMIN = {"X-API-Key": "admin-key", "X-Tenant-Id": "export_tenant"}
SYS = {"X-API-Key": "sys-key", "X-Tenant-Id": "export_tenant"}

INSTANCE = "export-manifest-001"

DECISION = {
    "instance_id": INSTANCE,
    "from_state": "submitted",
    "to_state": "approved",
    "model_version": "credit-model-v3.1",
    "agent_version": "underwriter-v1.0",
    "policy_version": "credit-policy-v2",
    "reason_code": "SCORE",
    "policy_rule": "p.r",
    "raw_inputs": {"credit_score": "742"},
}


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("ZORYNEX_API_KEYS", "admin-key:admin,sys-key:system")
    monkeypatch.setenv("ZORYNEX_WEBHOOK_SECRET", "export-test-secret")
    monkeypatch.setenv("ZORYNEX_SIGNING_KEY", "b" * 64)
    monkeypatch.setenv("ZORYNEX_DB_PATH", str(tmp_path / "proof.db"))
    monkeypatch.setenv("ZORYNEX_AUDIT_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("ZORYNEX_ANCHOR_DB_PATH", str(tmp_path / "anchors.db"))
    monkeypatch.setenv("ZORYNEX_KEYREGISTRY_DB_PATH", str(tmp_path / "keys.db"))
    monkeypatch.setenv("ZORYNEX_DRIFT_DB_PATH", str(tmp_path / "drift.db"))
    monkeypatch.setenv("ZORYNEX_ANCHOR_RFC3161", "false")
    yield


@pytest.fixture
def client():
    """Fresh app + storage, seeded with an approved model/agent/policy."""
    for mod_name in list(sys.modules.keys()):
        if mod_name.startswith("server") or mod_name in (
            "provable_ai.audit_log",
            "provable_ai.audit_anchor",
            "provable_ai.audit_keyregistry",
            "provable_ai.drift_detector",
        ):
            del sys.modules[mod_name]

    import provable_ai.storage as st
    import server.main as srv

    storage = st.SQLiteStorage(db_path=os.environ["ZORYNEX_DB_PATH"])
    storage.add_approved_model("credit-model-v3.1")
    storage.add_approved_agent("underwriter-v1.0")
    storage.add_approved_policy("credit-policy-v2")
    srv._storage = storage
    srv._engine = None

    return TestClient(srv.app, raise_server_exceptions=False)


def _record_decision(client) -> None:
    r = client.post("/decision", json=DECISION, headers=SYS)
    assert r.status_code == 200, r.text


class TestExportManifest:

    def test_manifest_without_ledger_does_not_report_valid_true(self, client):
        """The core regression: no ledger in the response means no validity claim."""
        _record_decision(client)

        r = client.get(f"/proof/export/{INSTANCE}", headers=ADMIN)
        assert r.status_code == 200, r.text
        manifest = r.json()

        assert manifest["valid"] is not True, (
            "manifest reported validity without a ledger to verify"
        )
        assert manifest["valid"] is False
        assert "ledger" not in manifest
        assert "ledger" not in manifest.get("proof", {})

    def test_manifest_carries_a_note_pointing_at_the_inline_export(self, client):
        """A false flag alone reads as a tamper finding; the note must say otherwise."""
        _record_decision(client)

        manifest = client.get(f"/proof/export/{INSTANCE}", headers=ADMIN).json()

        note = manifest.get("note", "")
        assert "inline=true" in note
        assert "not a tamper finding" in note
        assert manifest["full_package_url"].endswith("?inline=true")

    def test_inline_export_still_returns_the_verifiable_package(self, client):
        """The fix must not disturb the path that does carry a ledger."""
        _record_decision(client)

        r = client.get(f"/proof/export/{INSTANCE}?inline=true", headers=ADMIN)
        assert r.status_code == 200, r.text
        package = r.json()

        ledger = package["proof"]["ledger"]
        assert len(ledger) == 1
        assert ledger[0]["decision"]["to_state"] == "approved"
        # The package itself still asserts validity, because it can be checked.
        assert package["valid"] is True
        assert package["type"] == "provable-ai-proof-package"
