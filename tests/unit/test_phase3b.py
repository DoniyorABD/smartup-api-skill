"""Offline Phase 3B controls must never authorize live verification."""

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from smartup import deployment, phase3b
from smartup.read_verifier import OrgScopeSuspensionError
from smartup.sdk import OperationRegistry, OrganizationScopeError
from smartup.sdk.config import MOCK_BASE_URL
from smartup.security import SecurityError
from smartup.verification_store import OPEN_INCIDENT, VerificationStore


@pytest.fixture(scope="module")
def baseline():
    return deployment.run_offline_verification()


@pytest.fixture
def env(tmp_path, baseline, monkeypatch):
    # Share only the immutable synthetic input. Every test has fresh keys and storage.
    monkeypatch.setattr(deployment, "run_offline_verification", lambda: baseline)
    registry = OperationRegistry.from_default()
    monkeypatch.setattr(OperationRegistry, "from_default", lambda: registry)
    issuer, reviewer, admin = (Ed25519PrivateKey.generate() for _ in range(3))
    key = Fernet.generate_key()
    root = tmp_path / "private"
    store = VerificationStore(root, encryption_key=key, provision=True)
    config = dict(
        deployment_id="SYN-DEPLOYMENT",
        tenant_id="SYN-TENANT",
        filial_id="101",
        issuer=issuer.public_key(),
        operators=frozenset({"operator"}),
        reviewers={"reviewer": reviewer.public_key()},
        administrator=admin.public_key(),
    )

    def reopen(**changes):
        return phase3b.OfflinePreflight(
            VerificationStore(root, encryption_key=key), **(config | changes)
        )

    service = reopen()
    grant = service.issue("operator", issuer)
    run = service.capture(grant)
    service.review(
        run,
        expected_digest=service.inspect(run)["digest"],
        reviewer="reviewer",
        signer=reviewer,
        approve=True,
    )
    snapshot = service.inspect_plan(run)
    decision = dict(
        expected_digest=snapshot["digest"],
        signer=admin,
        isolated=True,
        read_only=True,
        synthetic_only=True,
        approve=True,
    )

    def prepare():
        service.record_mock_decision(run, **decision)
        service.countersign(run, signer=issuer)

    return SimpleNamespace(
        service=service,
        run=run,
        issuer=issuer,
        admin=admin,
        reviewer=reviewer,
        store=store,
        grant=grant,
        prepare=prepare,
        reopen=reopen,
        registry=registry,
        decision=decision,
        plan=snapshot["plan"],
        root=root,
    )


def test_preflight_signed_scope_separation_and_required_roles(env):
    plan = env.plan
    assert plan["incident"] == OPEN_INCIDENT
    assert plan["scope"]["origin"] == MOCK_BASE_URL
    assert plan["scope"]["environment"] == "offline-mock"
    assert plan["probe"]["body"] == {"limit": 1, "offset": 0}
    assert plan["probe"]["max_requests"] == plan["probe"]["max_pages"] == 1
    assert plan["probe"]["max_retries"] == 0
    for signer in (env.issuer, env.reviewer):
        with pytest.raises(SecurityError, match="Separate administrator"):
            env.reopen(administrator=signer.public_key())
    with pytest.raises(SecurityError):
        env.service.countersign(env.run, signer=env.issuer)
    for bad in (
        {"expected_digest": "other"},
        {"signer": env.issuer},
        {"isolated": False},
        {"read_only": False},
        {"synthetic_only": False},
        {"approve": 1},
    ):
        with pytest.raises(SecurityError):
            env.service.record_mock_decision(env.run, **(env.decision | bad))
    env.service.record_mock_decision(env.run, **env.decision)
    with pytest.raises(SecurityError):
        env.service.countersign(env.run, signer=env.admin)
    with pytest.raises(SecurityError):
        env.service.exercise(env.run, simulated_remaining=21)
    env.service.countersign(env.run, signer=env.issuer)
    for changed in (
        {"tenant_id": "other"},
        {"filial_id": "201"},
        {"deployment_id": "other"},
        {"administrator": Ed25519PrivateKey.generate().public_key()},
        {"reviewers": {"reviewer": Ed25519PrivateKey.generate().public_key()}},
    ):
        with pytest.raises(SecurityError):
            env.reopen(**changed).exercise(env.run, simulated_remaining=21)


def test_denial_is_final_and_approval_cannot_move_to_another_run(env):
    other = env.service.capture(env.grant)
    with pytest.raises(SecurityError):
        env.service.inspect_plan(other)
    env.service.review(
        other,
        expected_digest=env.service.inspect(other)["digest"],
        reviewer="reviewer",
        signer=env.reviewer,
        approve=True,
    )
    with pytest.raises(SecurityError, match="plan mismatch"):
        env.service.record_mock_decision(other, **env.decision)
    env.service.record_mock_decision(env.run, **(env.decision | {"approve": False}))
    with pytest.raises(SecurityError):
        env.reopen().record_mock_decision(env.run, **env.decision)
    with pytest.raises(SecurityError, match="approval required"):
        env.service.countersign(env.run, signer=env.issuer)


@pytest.mark.parametrize("fault", ["expired", "revoked", "incident", "decision", "permit"])
def test_stale_or_corrupt_state_blocks_before_mock_dispatch(env, monkeypatch, fault):
    env.prepare()
    worker = env.reopen()
    if fault == "expired":
        monkeypatch.setattr(deployment.time, "time", lambda: env.plan["expires"])
    elif fault == "revoked":
        env.service.revoke(env.grant.grant_id, env.issuer)
    elif fault == "incident":
        env.store.record_incident({"operation_id": "v2_order_list"})
    else:
        with env.store.transaction() as conn:
            conn.execute("UPDATE records SET sealed=? WHERE kind=?", (b"bad", "mock_" + fault))
    monkeypatch.setattr(phase3b, "_smoke", Mock(side_effect=AssertionError))
    with pytest.raises(SecurityError):
        worker.exercise(env.run, simulated_remaining=21)


@pytest.mark.parametrize("fault", ["activation", "project", "path", "hash", "body", "probe"])
def test_signed_plan_rejects_routing_contract_and_budget_drift(env, monkeypatch, fault):
    env.prepare()
    if fault == "activation":
        monkeypatch.setattr(phase3b.catalog, "ALPHA_RUNTIME_ACTIVATION_ENABLED", True)
    elif fault == "path":
        monkeypatch.setattr(env.registry.get("price_type"), "path", "/other")
    elif fault == "body":
        monkeypatch.setattr(phase3b, "build_bounded_read_payload", lambda op: ({"limit": 2}, {}))
    elif fault == "probe":
        monkeypatch.delitem(phase3b.BOUNDED_PROBE_REGISTRY, "price_type")
    else:
        field = "project_code" if fault == "project" else "operation_contract_hash"
        monkeypatch.setitem(phase3b.OPERATION_CONTRACT_INDEX["price_type"], field, "other")
    monkeypatch.setattr(phase3b, "_smoke", Mock(side_effect=AssertionError))
    with pytest.raises(SecurityError):
        env.service.exercise(env.run, simulated_remaining=21)


def test_single_use_across_workers_and_quota_floor(env):
    env.prepare()
    for quota in (None, True, "21", -1, 0, 20):
        with pytest.raises(SecurityError, match="quota"):
            env.service.exercise(env.run, simulated_remaining=quota)
    workers = [env.reopen() for _ in range(3)]
    barrier = Barrier(len(workers))

    def attempt(service):
        barrier.wait(timeout=15)
        try:
            return service.exercise(env.run, simulated_remaining=21)
        except SecurityError as exc:
            assert "budget consumed" in str(exc)
            return None

    with ThreadPoolExecutor(max_workers=len(workers)) as pool:
        results = [r for r in pool.map(attempt, workers) if r]
    assert len(results) == 1
    result = results[0]
    assert result["stop_reason"] == "quota_floor"
    assert result["smoke_mock_requests"] == 1
    assert result["phase3b_ready"] is result["activation_eligible"] is False
    assert env.store.load_incident()["incident_id"] == OPEN_INCIDENT
    with pytest.raises(OrgScopeSuspensionError):
        env.store.assert_not_suspended()
    with pytest.raises(OrgScopeSuspensionError):
        env.store.clear_incident({"suspended": False})
    with env.store.transaction() as conn:
        stored = env.store.get(conn, "mock_result", env.run)
    assert stored["result"] == result
    assert stored["probe"] == env.plan["probe"]
    assert "data" not in stored and "Authorization" not in json.dumps(stored)
    for value in (b"SYN-TENANT", b"price_type", env.decision["expected_digest"].encode()):
        assert value not in (env.root / "verification.sqlite").read_bytes()


@pytest.mark.parametrize("fault", ["failure", "revoked_before", "revoked_after", "mismatch"])
def test_interrupted_attempt_never_publishes_or_retries(env, monkeypatch, fault):
    env.prepare()
    other = env.reopen()
    smoke = phase3b._smoke

    def interrupt(*args):
        if fault == "failure":
            raise SecurityError("simulated interruption")
        if fault == "mismatch":
            raise OrganizationScopeError("private-canary")
        if fault == "revoked_before":
            other.revoke(env.grant.grant_id, env.issuer)
        result = smoke(*args)
        if fault == "revoked_after":
            other.revoke(env.grant.grant_id, env.issuer)
        return result

    dispatch = Mock(side_effect=interrupt)
    monkeypatch.setattr(phase3b, "_smoke", dispatch)
    for service in (env.service, other):
        with pytest.raises(SecurityError) as err:
            service.exercise(env.run, simulated_remaining=50)
        assert "private-canary" not in str(err.value)
    dispatch.assert_called_once()
    if fault == "mismatch":
        assert env.store.load_incident()["incident_id"] != OPEN_INCIDENT
    with env.store.transaction() as conn:
        assert env.store.get(conn, "mock_attempt", env.run)["reserved"]
        assert not conn.execute("SELECT 1 FROM records WHERE kind='mock_result'").fetchone()


def test_cli_no_real_transport_or_incident_mutation(tmp_path, monkeypatch, capsys):
    marker = tmp_path / "incident.json"
    marker.write_text('{"suspended":true}')
    monkeypatch.setenv("SMARTUP_INCIDENT_STATE_PATH", str(marker))
    monkeypatch.setenv("SMARTUP_LIVE_TESTS", "1")
    monkeypatch.setenv("SMARTUP_API_AUTH", "sensitive-canary")
    monkeypatch.setenv("SMARTUP_BASE_URL", "https://unexpected.invalid")
    forbidden = Mock(side_effect=AssertionError("network attempted"))
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", forbidden)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)
    for flag in ("--live", "--clear-incident", "--base-url"):
        with pytest.raises(SystemExit) as exc:
            phase3b.main([flag])
        assert exc.value.code == 2
    assert phase3b.main([]) == 0
    raw = capsys.readouterr().out
    result = json.loads(raw)
    assert result["execution"] == "offline_rehearsal"
    assert result["live_requests"] == 0
    assert result["operation"] == "price_type"
    assert result["phase3b_ready"] is result["activation_eligible"] is False
    assert OPEN_INCIDENT in result["phase3b_blockers"]
    assert result["evidence_classification"] == "mock_observation"
    for canary in ("sensitive-canary", "SYN-VERIFY", "Authorization", "unexpected.invalid"):
        assert canary not in raw
    assert marker.read_text() == '{"suspended":true}'
    forbidden.assert_not_called()


def test_normal_budget_stop_preserves_packaged_fixture(env):
    env.prepare()
    op = env.registry.get("price_type")
    before = json.dumps(op.synthetic_response_example)
    result = env.service.exercise(env.run, simulated_remaining=50)
    assert result["stop_reason"] == "request_budget"
    assert result["scope_confidence"] == "header_only_unverified"
    assert json.dumps(op.synthetic_response_example) == before


@pytest.mark.parametrize("fault", ["fixture", "provider"])
def test_missing_fixture_or_mock_credentials_cannot_dispatch(env, monkeypatch, fault):
    env.prepare()
    if fault == "fixture":
        monkeypatch.setattr(env.registry.get("price_type"), "synthetic_response_example", None)
    else:
        original = phase3b.SmartUpConfig.for_mock

        def with_untrusted_provider(**kwargs):
            return replace(original(**kwargs), credential_provider=Mock(is_live_credential=True))

        monkeypatch.setattr(phase3b.SmartUpConfig, "for_mock", with_untrusted_provider)
    monkeypatch.setattr(phase3b.SmartUpClient, "from_mock", Mock(side_effect=AssertionError))
    with pytest.raises(SecurityError):
        env.service.exercise(env.run, simulated_remaining=50)


def test_cli_failure_reports_hold_without_exception_details(monkeypatch, capsys):
    monkeypatch.setattr(phase3b, "rehearse", Mock(side_effect=SecurityError("private-canary")))
    assert phase3b.main([]) == 1
    raw = capsys.readouterr().out
    assert "private-canary" not in raw
    result = json.loads(raw)
    assert result["execution"] == "blocked"
    assert result["phase3b_ready"] is False
