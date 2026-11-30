"""
Ledger collision — a lost race must be a 409, not a 500.

The append path reads the tail, computes the next `sequence_id`, then inserts,
with no transaction spanning the two (`storage.py` tail read vs insert). Two
writers on the same instance can therefore both decide on the same sequence
number; the unique index on `(tenant_id, instance_id, sequence_id)` rejects the
loser. Before this fix the loser's `sqlite3.IntegrityError` escaped to the
generic handler and the caller got `500 INTERNAL_ERROR` — a status that says
"retry me" not at all, for a condition the API already models as
`DUPLICATE_SEQUENCE_ID` with a 409.

The test forces the interleaving deterministically: it lets a real second
engine commit the slot after this request has read the tail but before it
inserts, so the INSERT genuinely hits the unique index. Nothing is faked — the
competing entry is a normally signed proof, so the surviving chain still
verifies with the shipped CLI verifier.

Run: pytest tests/test_decision_collision.py -v
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent

ADMIN = {"X-API-Key": "admin-key", "X-Tenant-Id": "collision_tenant"}
SYS = {"X-API-Key": "sys-key", "X-Tenant-Id": "collision_tenant"}

INSTANCE = "collision-001"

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

RIVAL_INPUTS = {"credit_score": "999"}


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("ZORYNEX_API_KEYS", "admin-key:admin,sys-key:system")
    monkeypatch.setenv("ZORYNEX_WEBHOOK_SECRET", "collision-test-secret")
    monkeypatch.setenv("ZORYNEX_SIGNING_KEY", "c" * 64)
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


def _rival_engine():
    """A second writer on the same database file, as another worker would be."""
    import provable_ai.storage as st
    from provable_ai.engine import GovernanceEngine
    from provable_ai.signer import get_signer

    return GovernanceEngine(
        storage=st.SQLiteStorage(db_path=os.environ["ZORYNEX_DB_PATH"]),
        signer=get_signer(),
    )


def _record_rival_decision(engine) -> None:
    engine.record_decision(
        instance_id=INSTANCE,
        from_state="submitted",
        to_state="approved",
        model_version="credit-model-v3.1",
        agent_version="underwriter-v1.0",
        policy_version="credit-policy-v2",
        reason_code="SCORE",
        policy_rule="p.r",
        raw_inputs=RIVAL_INPUTS,
    )


class TestLedgerCollision:

    def test_lost_race_returns_409_not_500(self, client):
        """
        The window: this request read the tail, the rival commits the slot, then
        this request inserts. The unique index fires; the caller must see the
        same clean 409 the pre-insert check produces.
        """
        import server.main as srv

        storage = srv._storage
        real_validate = storage._validate_chain_integrity
        rival = _rival_engine()
        fired = {"count": 0}

        def validate_then_race(instance_id, sequence_id, previous_hash,
                               tenant_id="default"):
            real_validate(instance_id, sequence_id, previous_hash, tenant_id)
            if fired["count"] == 0:
                fired["count"] += 1
                # Another writer commits the sequence slot we just read.
                _record_rival_decision(rival)

        storage._validate_chain_integrity = validate_then_race
        try:
            r = client.post("/decision", json=DECISION, headers=SYS)
        finally:
            storage._validate_chain_integrity = real_validate

        assert fired["count"] == 1, "the race was not exercised"
        assert r.status_code == 409, r.text
        detail = r.json()["detail"]
        assert detail["error"] == "DUPLICATE_SEQUENCE_ID", r.text
        assert "sequence_id=1" in detail["message"], r.text

        # The loser wrote nothing: the rival's single entry is the whole chain.
        chain = client.get(f"/chain/{INSTANCE}", headers=ADMIN).json()
        assert chain["chain_length"] == 1

    def test_chain_still_verifies_after_the_collision(self, client, tmp_path):
        """A rejected collision must leave a verifiable chain, not a damaged one."""
        import server.main as srv

        storage = srv._storage
        real_validate = storage._validate_chain_integrity
        rival = _rival_engine()

        def validate_then_race(instance_id, sequence_id, previous_hash,
                               tenant_id="default"):
            real_validate(instance_id, sequence_id, previous_hash, tenant_id)
            if not getattr(validate_then_race, "fired", False):
                validate_then_race.fired = True
                _record_rival_decision(rival)

        storage._validate_chain_integrity = validate_then_race
        try:
            r = client.post("/decision", json=DECISION, headers=SYS)
        finally:
            storage._validate_chain_integrity = real_validate

        assert r.status_code == 409, r.text

        exported = client.get(
            f"/proof/export/{INSTANCE}?inline=true", headers=ADMIN
        )
        assert exported.status_code == 200, exported.text
        package = exported.json()
        assert len(package["proof"]["ledger"]) == 1

        pkg_path = tmp_path / "package.json"
        pkg_path.write_text(exported.text)

        verifier = REPO_ROOT / "verify" / "verify_package.py"
        run = subprocess.run(
            [sys.executable, str(verifier), str(pkg_path)],
            cwd=REPO_ROOT, capture_output=True, text=True,
        )
        assert run.returncode == 0, (run.stdout + run.stderr)[-2000:]
        assert "PACKAGE IS INTERNALLY CONSISTENT" in run.stdout

    def test_other_integrity_errors_are_not_masked_as_duplicates(self, client):
        """
        Only the two ledger chain indexes map to 409. A different constraint
        violation on the same table must still surface as a server error — the
        fix must not turn every IntegrityError into a plausible-looking 409.
        """
        import server.main as srv

        cur = srv._storage.conn.cursor()
        cur.execute("""
            CREATE TRIGGER test_block_insert BEFORE INSERT ON ledger
            BEGIN
                SELECT RAISE(ABORT, 'simulated unrelated constraint');
            END
        """)
        srv._storage.conn.commit()

        r = client.post("/decision", json=DECISION, headers=SYS)

        assert r.status_code == 500, r.text
        body = r.json()
        assert body.get("error") == "INTERNAL_ERROR", r.text
        assert "DUPLICATE_SEQUENCE_ID" not in r.text


class TestUniqueViolationClassifier:

    @pytest.mark.parametrize("message, expected", [
        ("UNIQUE constraint failed: ledger.tenant_id, ledger.instance_id, "
         "ledger.sequence_id", "sequence_id"),
        ("UNIQUE constraint failed: ledger.tenant_id, ledger.instance_id, "
         "ledger.current_hash", "current_hash"),
        ("UNIQUE constraint failed: ledger.id", None),
        ("UNIQUE constraint failed: instances.tenant_id, instances.instance_id", None),
        ("NOT NULL constraint failed: ledger.current_hash", None),
        ("FOREIGN KEY constraint failed", None),
        ("database is locked", None),
    ])
    def test_classification(self, message, expected):
        import sqlite3

        from provable_ai.storage import _ledger_unique_violation

        assert _ledger_unique_violation(sqlite3.IntegrityError(message)) == expected
