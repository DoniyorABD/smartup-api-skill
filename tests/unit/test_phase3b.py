"""Offline Phase 3B controls must never authorize live verification."""

import json
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from smartup import deployment, offline_campaign, phase3b
from smartup.read_verifier import OrgScopeSuspensionError
from smartup.sdk import OperationRegistry, OrganizationScopeError
from smartup.sdk.config import MOCK_BASE_URL
from smartup.security import SecurityError
from smartup.verification_store import OPEN_INCIDENT, VerificationStore, canonical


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

    def reopen(service_type=phase3b.OfflinePreflight, **changes):
        return service_type(VerificationStore(root, encryption_key=key), **(config | changes))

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


@pytest.fixture
def batch(env):
    env.prepare()
    marker = env.root / "synthetic-marker.json"
    marker.write_bytes(canonical(env.store.load_incident()))

    def worker(**changes):
        return env.reopen(offline_campaign.OfflineCampaign, rehearsal_marker=marker, **changes)

    service = worker()
    run = env.run
    service.exercise(run, simulated_remaining=24)

    def sign(step, approve=True, **changes):
        key = {"campaign_admin": env.admin, "campaign_issuer": env.issuer}.get(step, env.reviewer)
        args = dict(
            expected_digest=service.inspect_step(run, step)["digest"],
            signer=key,
            reviewer="reviewer" if key is env.reviewer else "",
            approve=approve,
        )
        service.decide(run, step, **(args | changes))

    def stage():
        service.stage(run, ["order_export", "v2_inventory_list"])

    def permit():
        stage()
        for step in ("smoke_review", "campaign_admin", "campaign_issuer"):
            sign(step)

    return SimpleNamespace(
        service=service,
        run=run,
        marker=marker,
        worker=worker,
        sign=sign,
        permit=permit,
        stage=stage,
    )


def test_follow_up_is_distinct_bounded_and_requires_company_feed_opt_in(batch):
    for invalid in (
        [],
        ["price_type"],
        ["unknown"],
        ["staff_export"],
        ["order_import"],
        ["order_change_status"],
        ["order_export", "order_export"],
        ["v2_order_list"],
        ["v2_order_products_list"],
    ):
        with pytest.raises(SecurityError):
            batch.service.stage(batch.run, invalid)
    with pytest.raises(SecurityError, match="budget"):
        batch.service.stage(
            batch.run, ["order_export", "balance", "product_price", "extra_cost_export"]
        )
    batch.service.stage(batch.run, ["v2_order_list"], company_feeds=True)
    snapshot = batch.service.inspect_step(batch.run, "smoke_review")
    assert snapshot["evidence"]["plan"]["company_feeds"] is True
    assert snapshot["evidence"]["plan"]["max_requests"] == 1


def test_smoke_stop_cannot_be_overridden(env):
    env.prepare()
    path = env.root / "marker"
    path.write_bytes(canonical(env.store.load_incident()))
    service = env.reopen(offline_campaign.OfflineCampaign, rehearsal_marker=path)
    with pytest.raises(SecurityError):
        service.stage(env.run, ["order_export"])
    service.exercise(env.run, simulated_remaining=21)
    with pytest.raises(SecurityError, match="quota"):
        service.stage(env.run, ["order_export"])


def test_campaign_cannot_skip_review_or_replace_a_denial(env, batch):
    batch.stage()
    with pytest.raises(SecurityError):
        batch.service.inspect_step(batch.run, "campaign_admin")
    with pytest.raises(SecurityError):
        batch.sign("smoke_review", signer=env.admin)
    with pytest.raises(SecurityError):
        batch.sign("smoke_review", expected_digest=env.decision["expected_digest"])
    batch.sign("smoke_review")
    with pytest.raises(SecurityError):
        batch.sign("campaign_admin", signer=env.issuer)
    batch.sign("campaign_admin", approve=False)
    with pytest.raises(SecurityError):
        batch.sign("campaign_admin")
    with pytest.raises(SecurityError):
        batch.service.execute_campaign(batch.run)
    with pytest.raises(SecurityError):
        batch.stage()


@pytest.mark.parametrize(
    "fault",
    [
        "deleted",
        "mismatched",
        "cleared",
        "unreadable",
        "new_incident",
        "corrupt_permit",
        "expired",
        "revoked",
        "wrong_key",
        "changed_probe",
    ],
)
def test_invalid_authority_or_local_incident_stops_before_campaign(env, batch, monkeypatch, fault):
    batch.permit()
    service = batch.worker()
    if fault == "deleted":
        batch.marker.unlink()
    elif fault == "mismatched":
        batch.marker.write_bytes(canonical(env.store.load_incident() | {"incident_id": "stale"}))
    elif fault == "cleared":
        batch.marker.write_bytes(canonical(env.store.load_incident() | {"suspended": False}))
    elif fault == "unreadable":
        batch.marker.write_bytes(b"not-json")
    elif fault == "new_incident":
        env.store.record_incident({"operation_id": "order_export"})
    elif fault == "corrupt_permit":
        with env.store.transaction() as conn:
            conn.execute("UPDATE records SET sealed=? WHERE kind='campaign_issuer'", (b"bad",))
    elif fault == "expired":
        monkeypatch.setattr(deployment.time, "time", lambda: env.plan["expires"])
    elif fault == "revoked":
        env.service.revoke(env.grant.grant_id, env.issuer)
    elif fault == "wrong_key":
        service = batch.worker(administrator=Ed25519PrivateKey.generate().public_key())
    elif fault == "changed_probe":
        # Same row shape and count. Only the synthetic value changed.
        data = env.registry.get("v2_inventory_list").synthetic_response_example["data"]
        data[0]["name"] = "private-canary"
    forbidden = Mock(side_effect=AssertionError)
    monkeypatch.setattr(offline_campaign, "_check_read", forbidden)
    with pytest.raises(SecurityError):
        service.execute_campaign(batch.run)
    forbidden.assert_not_called()


@pytest.mark.parametrize("fault", ["revoke", "marker", "mismatch", "contract", "dispatch"])
def test_campaign_interruption_consumes_budget_without_partial_publication(
    env, batch, monkeypatch, fault
):
    batch.permit()
    original = offline_campaign._check_read

    def interrupt(registry, op, *, before_dispatch):
        if fault == "dispatch":
            before_dispatch("wrong-digest")
        row = original(registry, op, before_dispatch=before_dispatch)
        if fault == "revoke":
            env.service.revoke(env.grant.grant_id, env.issuer)
        elif fault == "marker":
            batch.marker.write_bytes(b"corrupt")
        elif fault == "mismatch":
            return {"status": "failed", "reason": "organization_mismatch"}
        elif fault == "contract":
            return {**row, "row_count": 0}
        return row

    read = Mock(side_effect=interrupt)
    monkeypatch.setattr(offline_campaign, "_check_read", read)
    for service in (batch.service, batch.worker()):
        with pytest.raises(SecurityError):
            service.execute_campaign(batch.run)
    read.assert_called_once()
    with env.store.transaction() as conn:
        assert env.store.get(conn, "campaign_attempt", batch.run)["reserved"]
        assert not conn.execute("SELECT 1 FROM records WHERE kind='campaign_results'").fetchone()
    assert (env.store.load_incident()["incident_id"] != OPEN_INCIDENT) == (fault == "mismatch")


def test_signed_results_rechecked_on_reopen_and_redacted(env, batch):
    batch.permit()
    service = batch.service
    run = batch.run
    with pytest.raises(SecurityError):
        service.inspect_step(run, "result_review")
    service.execute_campaign(run)
    assert service.assess_campaign(run)["offline_campaign"] == "blocked"
    with pytest.raises(SecurityError):
        batch.worker().execute_campaign(run)
    with pytest.raises(SecurityError):
        batch.sign(
            "result_review", expected_digest=service.inspect_step(run, "smoke_review")["digest"]
        )
    with pytest.raises(SecurityError):
        batch.sign("result_review", signer=env.issuer)
    batch.sign("result_review")
    report = batch.worker().assess_campaign(run)
    assert report["offline_campaign"] == "passed"
    assert report["documented_reads_covered"] == 3
    assert report["stop_reason"] == "request_budget"
    assert report["phase3b_ready"] is report["activation_eligible"] is False
    for secret in ("SYN-TENANT", run, "operator", "reviewer", "order_export", "Authorization"):
        assert secret not in json.dumps(report)
    raw = (env.root / "verification.sqlite").read_bytes()
    assert b"order_export" not in raw and b"SYN-TENANT" not in raw
    env.service.revoke(env.grant.grant_id, env.issuer)
    assert service.assess_campaign(run)["offline_campaign"] == "blocked"


@pytest.mark.parametrize(
    "kind", ["campaign_results", "result_review", "campaign_attempt", "mock_result"]
)
def test_tampered_history_invalidates_assessment(env, batch, kind):
    batch.permit()
    batch.service.execute_campaign(batch.run)
    batch.sign("result_review")
    with env.store.transaction() as conn:
        conn.execute("UPDATE records SET sealed=? WHERE kind=?", (b"corrupt", kind))
    verdict = batch.worker().assess_campaign(batch.run)
    assert verdict["offline_campaign"] == "blocked" and verdict["phase3b_ready"] is False


def test_full_campaign_cli_is_mock_only_even_with_live_settings(tmp_path, monkeypatch, capsys):
    marker = tmp_path / "real-marker.json"
    marker.write_bytes(b'{"suspended":true}')
    monkeypatch.setenv("SMARTUP_INCIDENT_STATE_PATH", str(marker))
    monkeypatch.setenv("SMARTUP_LIVE_TESTS", "1")
    monkeypatch.setenv("SMARTUP_API_AUTH", "private-canary")

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected network access")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", forbidden)
    for arg in ("--live", "--clear-incident", "--base-url"):
        with pytest.raises(SystemExit) as err:
            offline_campaign.main([arg])
        assert err.value.code == 2
    assert offline_campaign.main([]) == 0
    raw = capsys.readouterr().out
    assert "private-canary" not in raw
    result = json.loads(raw)
    assert result["offline_campaign"] == "passed"
    assert result["documented_reads_covered"] == 54
    assert result["smoke_mock_requests"] == 1 and result["follow_up_mock_requests"] == 53
    assert result["live_requests"] == 0 and result["stop_reason"] == "quota_floor"
    assert result["phase3b_ready"] is result["activation_eligible"] is False
    assert OPEN_INCIDENT in result["phase3b_blockers"]
    assert marker.read_bytes() == b'{"suspended":true}'


@pytest.mark.parametrize("status", [302, 429, 503, 200])
def test_mock_http_faults_stop_without_retry_or_partial_evidence(env, batch, monkeypatch, status):
    batch.service.stage(batch.run, ["v2_order_list", "balance"], company_feeds=True)
    for step in ("smoke_review", "campaign_admin", "campaign_issuer"):
        batch.sign(step)
    calls = []
    original = httpx.MockTransport.handle_request

    def inject(transport, request):
        calls.append(request.url)
        response = original(transport, request)
        if status == 200:
            payload = response.json()
            payload["data"][0]["filial_id"] = "987654321"
            return httpx.Response(200, json=payload)
        return httpx.Response(
            status,
            headers={"Location": "https://unexpected.invalid"},
            json={"error": "sensitive-canary"},
        )

    monkeypatch.setattr(httpx.MockTransport, "handle_request", inject)
    with pytest.raises(SecurityError) as exc:
        batch.service.execute_campaign(batch.run)
    assert "sensitive-canary" not in str(exc.value) and "987654321" not in str(exc.value)
    assert len(calls) == 1 and calls[0].host == "mock.smartup.invalid"
    assert (env.store.load_incident()["incident_id"] != OPEN_INCIDENT) == (status == 200)
    with env.store.transaction() as conn:
        assert not conn.execute("SELECT 1 FROM records WHERE kind='campaign_results'").fetchone()
