"""Phase 3A trust boundaries, persistence, encrypted evidence and operational readiness."""

import json
import os
import sqlite3
import subprocess
import sys
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from smartup import deployment, readiness
from smartup.deployment import OfflineDeployment
from smartup.read_verifier import OrgScopeSuspensionError
from smartup.security import SecurityError
from smartup.verification_store import OPEN_INCIDENT, VerificationStore


@pytest.fixture
def env(tmp_path):
    key = Fernet.generate_key()
    issuer = Ed25519PrivateKey.generate()
    reviewer = Ed25519PrivateKey.generate()
    root = tmp_path / "private"
    store = VerificationStore(root, encryption_key=key, provision=True)
    config = dict(
        deployment_id="SYN-DEPLOYMENT",
        tenant_id="SYN-TENANT",
        filial_id="101",
        issuer=issuer.public_key(),
        operators=frozenset({"operator"}),
        reviewers={"independent": reviewer.public_key()},
    )

    def reopen(**changes):
        return OfflineDeployment(VerificationStore(root, encryption_key=key), **(config | changes))

    return SimpleNamespace(
        root=root,
        db=root / "verification.sqlite",
        key=key,
        issuer=issuer,
        reviewer=reviewer,
        store=store,
        first=OfflineDeployment(store, **config),
        reopen=reopen,
    )


def test_authority_scope_signatures_expiry_and_revoke(env, monkeypatch):
    clock = Mock(return_value=100)
    monkeypatch.setattr(deployment.time, "time", clock)
    grant = env.first.issue("operator", env.issuer, ttl_seconds=60)
    with pytest.raises(SecurityError, match="Untrusted"):
        env.first.issue("operator", env.reviewer)
    for bad in (0, -1, True, 3601):
        with pytest.raises(SecurityError):
            env.first.issue("operator", env.issuer, ttl_seconds=bad)
    with pytest.raises(SecurityError):
        env.first.issue("unknown", env.issuer)
    with pytest.raises(SecurityError):
        env.first.capture(replace(grant, signature=b"invalid"))
    for change in (
        {"deployment_id": "other"},
        {"tenant_id": "other"},
        {"filial_id": "102"},
        {"operators": frozenset({"new"})},
        {"issuer": Ed25519PrivateKey.generate().public_key()},
    ):
        with pytest.raises(SecurityError):
            env.reopen(**change).capture(grant)
    for when in (99, 160):
        clock.return_value = when
        with pytest.raises(SecurityError, match="expired or not yet valid"):
            env.reopen().capture(grant)
    clock.return_value = 101
    with pytest.raises(SecurityError):
        env.first.revoke(grant.grant_id, env.reviewer)
    second = env.reopen()
    env.first.revoke(grant.grant_id, env.issuer)
    env.first.revoke(grant.grant_id, env.issuer)
    for worker in (second, env.reopen()):
        with pytest.raises(SecurityError, match="revoked"):
            worker.capture(grant)


def test_revocation_during_replay_discards_pending_run(env, monkeypatch):
    grant = env.first.issue("operator", env.issuer)
    second = env.reopen()

    def racing_run():
        second.revoke(grant.grant_id, env.issuer)
        return {"status": "passed", "records": []}

    monkeypatch.setattr(deployment, "run_offline_verification", racing_run)
    with pytest.raises(SecurityError, match="revoked"):
        env.first.capture(grant)
    with env.store.transaction() as conn:
        assert not conn.execute("SELECT 1 FROM records WHERE kind='run'").fetchall()


def test_incident_visible_across_processes_no_clearance_or_credential_leak(env):
    grant = env.first.issue("operator", env.issuer)
    assert env.store.load_incident()["incident_id"] == OPEN_INCIDENT
    code = """
from pathlib import Path
import sys
from smartup.verification_store import VerificationStore
store = VerificationStore(Path(sys.argv[1]), encryption_key=sys.stdin.buffer.read())
store.record_incident({"operation_id":"v2_order_list","notes":"sensitive-canary","suspended":False})
"""
    subprocess.run(  # noqa: S603
        [sys.executable, "-c", code, str(env.root)], input=env.key, check=True, timeout=30
    )
    state = env.store.load_incident()
    assert state["incident_id"] != OPEN_INCIDENT and state["suspended"] is True
    assert "sensitive-canary" not in json.dumps(state)
    with pytest.raises(SecurityError, match="incident changed"):
        env.first.capture(grant)
    with pytest.raises(OrgScopeSuspensionError):
        env.store.clear_incident({"suspended": False})
    with pytest.raises(OrgScopeSuspensionError):
        env.store.assert_not_suspended()
    with pytest.raises(FileExistsError):
        VerificationStore(env.root, encryption_key=env.key, provision=True)
    assert env.store.load_incident() == state


def test_encrypted_evidence_review_is_bound_and_single_decision(env, monkeypatch):
    grant = env.first.issue("operator", env.issuer)
    run_id = env.first.capture(grant)
    other = env.reopen()
    snapshot = other.inspect(run_id)
    assert snapshot["report"]["summary"]["passed"] == 54
    assert snapshot["report"]["activation_eligible"] is False
    assert readiness.assess(other, run_id)["phase3a"] == "blocked"
    decision = dict(
        expected_digest=snapshot["digest"],
        reviewer="independent",
        signer=env.reviewer,
        approve=True,
    )
    for change in (
        {"expected_digest": "unrelated"},
        {"reviewer": "operator"},
        {"signer": env.issuer},
    ):
        with pytest.raises(SecurityError):
            other.review(run_id, **(decision | change))
    other.review(run_id, **decision)
    with pytest.raises(SecurityError):
        env.first.review(run_id, **(decision | {"approve": False}))
    result = readiness.assess(env.reopen(), run_id)
    assert result["phase3a"] == "passed" and result["phase3b_ready"] is False
    assert result["activation_eligible"] is False
    assert OPEN_INCIDENT in result["phase3b_blockers"]
    raw = env.db.read_bytes()
    for value in (
        b"SYN-TENANT",
        b"operator",
        b"independent",
        b"v2_order_list",
        snapshot["digest"].encode(),
        env.key,
    ):
        assert value not in raw
    snapshot["report"]["records"][0]["operation_contract_hash"] = "changed"
    monkeypatch.setattr(deployment, "run_offline_verification", lambda: snapshot["report"])
    assert readiness.assess(other, run_id)["phase3a"] == "blocked"
    env.first.revoke(grant.grant_id, env.issuer)
    with pytest.raises(SecurityError, match="revoked"):
        other.verify_review(run_id)


def test_denied_or_failed_evidence_never_approved(env, monkeypatch):
    for change in (
        {"status": "failed"},
        {"activation_eligible": True},
        {"evidence_classification": "runtime_bound"},
    ):
        report = {
            "status": "passed",
            "records": [],
            "activation_eligible": False,
            "evidence_classification": "mock_observation",
        } | change
        monkeypatch.setattr(deployment, "run_offline_verification", Mock(return_value=report))
        grant = env.first.issue("operator", env.issuer)
        run = env.first.capture(grant)
        args = dict(
            expected_digest=env.first.inspect(run)["digest"],
            reviewer="independent",
            signer=env.reviewer,
        )
        with pytest.raises(SecurityError, match="Only passing"):
            env.first.review(run, approve=True, **args)
        env.first.review(run, approve=False, **args)
        assert readiness.assess(env.first, run)["phase3a"] == "blocked"


def test_roles_and_encryption_keys_fail_closed(env):
    for changes in (
        {"reviewers": {"operator": env.reviewer.public_key()}},
        {"reviewers": {"different": env.issuer.public_key()}},
        {"operators": frozenset()},
        {"tenant_id": " "},
    ):
        with pytest.raises(SecurityError):
            env.reopen(**changes)
    with pytest.raises(SecurityError):
        VerificationStore(env.root, encryption_key=Fernet.generate_key())


@pytest.mark.parametrize("fault", ["deleted", "corrupt", "swapped"])
def test_unknown_incident_never_recreated_or_treated_as_clear(env, fault):
    if fault == "deleted":
        env.db.unlink()
    elif fault == "corrupt":
        env.db.write_bytes(b"invalid database")
    else:
        with sqlite3.connect(env.db) as conn:
            conn.execute(
                "UPDATE records SET sealed=(SELECT sealed FROM records "
                "WHERE kind='incident') WHERE kind='current'"
            )
        conn.close()
    with pytest.raises(OrgScopeSuspensionError):
        env.store.assert_not_suspended()
    with pytest.raises(SecurityError):
        env.reopen()
    if fault == "deleted":
        assert not env.db.exists()


def test_directory_controls(env, tmp_path):
    repo = tmp_path / "checkout"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main")
    with pytest.raises(SecurityError, match="Git"):
        VerificationStore(repo / "private", encryption_key=env.key, provision=True)
    if os.name == "posix":
        link = tmp_path / "link"
        link.symlink_to(env.root, target_is_directory=True)
        with pytest.raises(SecurityError):
            VerificationStore(link, encryption_key=env.key)
        env.db.chmod(0o644)
        with pytest.raises(SecurityError):
            env.reopen()


def test_readiness_cli_distinguishes_offline_pass_from_live_hold(monkeypatch, capsys):
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", Mock(side_effect=AssertionError))
    monkeypatch.setenv("SMARTUP_LIVE_TESTS", "1")
    monkeypatch.setenv("SMARTUP_PASSWORD", "SYN-CANARY")
    assert readiness.main(["--require-phase3b"]) == 2
    raw = capsys.readouterr().out
    assert "SYN-CANARY" not in raw
    verdict = json.loads(raw)
    assert verdict["execution"] == "disposable_rehearsal"
    assert verdict["contracts"]["passed"] == 54
    assert verdict["phase3b_ready"] is False


def test_mismatch_during_capture_invalidates_every_worker_grant(env, monkeypatch):
    first = env.first.issue("operator", env.issuer)
    second = env.reopen().issue("operator", env.issuer)
    mismatch = {"operation_id": "v2_order_list", "reason": "organization_mismatch"}
    replay = Mock(return_value={"status": "failed", "records": [mismatch]})
    monkeypatch.setattr(deployment, "run_offline_verification", replay)
    with pytest.raises(SecurityError, match="Organization mismatch"):
        env.first.capture(first)
    with pytest.raises(SecurityError, match="incident changed"):
        env.reopen().capture(second)
    replay.assert_called_once()
    assert env.store.load_incident()["incident_id"] != OPEN_INCIDENT


@pytest.mark.parametrize("kind", ["grant", "run", "decision"])
def test_corrupt_evidence_blocks_assessment_before_replay(env, monkeypatch, kind):
    grant = env.first.issue("operator", env.issuer)
    run = env.first.capture(grant)
    env.first.review(
        run,
        expected_digest=env.first.inspect(run)["digest"],
        reviewer="independent",
        signer=env.reviewer,
        approve=True,
    )
    with env.store.transaction() as conn:
        conn.execute("UPDATE records SET sealed=? WHERE kind=?", (b"corrupt", kind))
    monkeypatch.setattr(deployment, "run_offline_verification", Mock(side_effect=AssertionError))
    assert readiness.assess(env.reopen(), run)["phase3a"] == "blocked"
