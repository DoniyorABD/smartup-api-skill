"""Offline Phase 3B preflight. No live clearance, transport or credentials."""

from __future__ import annotations

import argparse
import json
import sqlite3
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from smartup import catalog
from smartup.deployment import OfflineDeployment, _digest, _verify
from smartup.models import OperationRisk
from smartup.offline_verification import mock_probe_digest
from smartup.read_verifier import BOUNDED_PROBE_REGISTRY, build_bounded_read_payload
from smartup.readiness import live_hold
from smartup.sdk import (
    ContractValidationMode,
    MockCredentialProvider,
    OperationRegistry,
    OrganizationScopeError,
    SmartUpClient,
    SmartUpConfig,
    SmartUpError,
)
from smartup.sdk.config import MOCK_BASE_URL
from smartup.sdk.generated_contracts import OPERATION_CONTRACT_INDEX
from smartup.sdk.quota import QuotaStatus, parse_quota_state
from smartup.security import SecurityError
from smartup.verification_store import VerificationStore, canonical

_OP = "price_type"
_PATH = "/b/anor/api/v2/mkr/price_type$export"
_FLOOR = 20
_HASHES = ("request_contract_hash", "response_contract_hash", "operation_contract_hash")


def _probe(registry: OperationRegistry) -> dict[str, Any]:
    """Pin the only candidate to the reviewed request and current packaged contracts."""
    op = registry.get(_OP)
    spec = BOUNDED_PROBE_REGISTRY.get(_OP)
    index = OPERATION_CONTRACT_INDEX.get(_OP, {})
    hashes = dict(zip(_HASHES, registry.contract_hashes(_OP), strict=True))
    if (
        catalog.ALPHA_RUNTIME_ACTIVATION_ENABLED
        or any(o.enabled for o in registry.catalog.operations)
        or op.id != _OP
        or op.risk != OperationRisk.READ
        or not op.official_verified
        or op.http_method != "POST"
        or op.path != _PATH
        or not spec
        or spec.operation_id != _OP
        or spec.mode != "offset_limit_1"
        or spec.required_inputs
        or index.get("risk") != "read"
        or index.get("project_code") != "trade"
        or any(index.get(k) != v for k, v in hashes.items())
    ):
        raise SecurityError("Unapproved smoke probe or contract drift")
    body, headers = build_bounded_read_payload(op)
    if canonical(body) != canonical({"limit": 1, "offset": 0}) or headers:
        raise SecurityError("Unapproved smoke payload")
    return {
        "operation": _OP,
        "method": op.http_method,
        "path": _PATH,
        "project": "trade",
        "mock_probe_digest": mock_probe_digest(op),
        "mock_tenant": "SYN-VERIFY",
        "mock_filial": "101",
        "body": body,
        "max_requests": 1,
        "max_pages": 1,
        "max_retries": 0,
        "quota_floor": _FLOOR,
        **hashes,
    }


class OfflinePreflight(OfflineDeployment):
    """Rehearse separation of duties for one synthetic smoke probe per reviewed run."""

    def __init__(
        self,
        store: VerificationStore,
        *,
        deployment_id: str,
        tenant_id: str,
        filial_id: str,
        issuer: Ed25519PublicKey,
        operators: frozenset[str],
        reviewers: Mapping[str, Ed25519PublicKey],
        administrator: Ed25519PublicKey,
        rehearsal_marker: Path | None = None,
    ) -> None:
        super().__init__(
            store,
            deployment_id=deployment_id,
            tenant_id=tenant_id,
            filial_id=filial_id,
            issuer=issuer,
            operators=operators,
            reviewers=reviewers,
        )
        if administrator.public_bytes_raw() in {
            key.public_bytes_raw() for key in (issuer, *reviewers.values())
        }:
            raise SecurityError("Separate administrator key required")
        self._administrator = administrator
        self._marker = rehearsal_marker

    def _check_marker(self, conn: sqlite3.Connection) -> None:
        """Only compare a host-provided synthetic marker. Never clear either store."""
        if self._marker is None:
            raise SecurityError("Rehearsal incident marker required")
        try:
            if self._marker.is_symlink() or not self._marker.is_file():
                raise SecurityError("Invalid rehearsal marker")
            data = self._marker.read_bytes()
        except OSError:
            raise SecurityError("Rehearsal marker unavailable") from None
        if data != canonical(self._store.current(conn)):
            raise SecurityError("Local and shared rehearsal incidents disagree")

    def _plan(self, conn: sqlite3.Connection, run_id: str, probe: dict[str, Any]) -> dict[str, Any]:
        if self._marker is not None:
            self._check_marker(conn)
        run = self._approved_run(conn, run_id)
        report = run["report"]
        rows = [r for r in report["records"] if r["operation_id"] == _OP]
        if (
            report["status"] != "passed"
            or report["activation_eligible"] is not False
            or report["evidence_classification"] != "mock_observation"
            or len(rows) != 1
            or rows[0]["status"] != "passed"
            or any(rows[0].get(k) != probe[k] for k in (*_HASHES, "mock_probe_digest"))
        ):
            raise SecurityError("Missing reviewed mock contract")
        grant = self._store.get(conn, "grant", run["grant"])["claims"]
        return {
            "purpose": "phase3b.mock-plan.v1",
            "scope": grant["scope"],
            "run": run_id,
            "reviewed_digest": run["digest"],
            "grant": run["grant"],
            "operator": grant["operator"],
            "incident": grant["incident"],
            "issued": grant["issued"],
            "expires": grant["expires"],
            "probe": probe,
        }

    def inspect_plan(self, run_id: str) -> dict[str, Any]:
        """Return a private plan for independent inspection. Never print the scope."""
        probe = _probe(OperationRegistry.from_default())
        with self._store.transaction() as conn:
            plan = self._plan(conn, run_id, probe)
            return {"plan": plan, "digest": _digest(plan)}

    def record_mock_decision(
        self,
        run_id: str,
        *,
        expected_digest: str,
        signer: Ed25519PrivateKey,
        isolated: bool,
        read_only: bool,
        synthetic_only: bool,
        approve: bool,
    ) -> None:
        """One signed simulation decision. This cannot transition an incident."""
        flags = (isolated, read_only, synthetic_only, approve)
        if any(type(flag) is not bool for flag in flags) or (approve and not all(flags)):
            raise SecurityError("Explicit isolation, read-only and synthetic scope required")
        probe = _probe(OperationRegistry.from_default())
        with self._store.transaction() as conn:
            plan = self._plan(conn, run_id, probe)
            if expected_digest != _digest(plan):
                raise SecurityError("Inspected plan mismatch")
            claims = {
                "purpose": "phase3b.mock-decision.v1",
                "plan": plan,
                "approved": approve,
                "isolated": isolated,
                "read_only": read_only,
                "synthetic_only": synthetic_only,
                "recorded": int(time.time()),
            }
            signature = signer.sign(canonical(claims))
            _verify(self._administrator, signature, claims)
            self._store.put(
                conn, "mock_decision", run_id, {"claims": claims, "signature": signature.hex()}
            )

    def _permit_claims(
        self, conn: sqlite3.Connection, run_id: str, probe: dict[str, Any]
    ) -> dict[str, Any]:
        plan = self._plan(conn, run_id, probe)
        signed = self._store.get(conn, "mock_decision", run_id)
        decision = signed["claims"]
        _verify(self._administrator, bytes.fromhex(signed["signature"]), decision)
        if (
            decision["purpose"] != "phase3b.mock-decision.v1"
            or canonical(decision["plan"]) != canonical(plan)
            or any(
                decision[k] is not True
                for k in ("approved", "isolated", "read_only", "synthetic_only")
            )
        ):
            raise SecurityError("Current mock administrator approval required")
        return {"purpose": "phase3b.mock-permit.v1", "decision_digest": _digest(signed)}

    def countersign(self, run_id: str, *, signer: Ed25519PrivateKey) -> None:
        probe = _probe(OperationRegistry.from_default())
        with self._store.transaction() as conn:
            claims = self._permit_claims(conn, run_id, probe)
            signature = signer.sign(canonical(claims))
            _verify(self._issuer, signature, claims)
            self._store.put(conn, "mock_permit", run_id, {"signature": signature.hex()})

    def _check_permit(self, conn: sqlite3.Connection, run_id: str, probe: dict[str, Any]) -> None:
        claims = self._permit_claims(conn, run_id, probe)
        permit = self._store.get(conn, "mock_permit", run_id)
        _verify(self._issuer, bytes.fromhex(permit["signature"]), claims)

    def exercise(self, run_id: str, *, simulated_remaining: int) -> dict[str, Any]:
        """Reserve before dispatch. Failures consume the reservation, including crashes."""
        if type(simulated_remaining) is not int or not _FLOOR < simulated_remaining <= 2**63 - 1:
            raise SecurityError("Unknown or insufficient simulated quota")
        registry = OperationRegistry.from_default()
        probe = _probe(registry)
        with self._store.transaction() as conn:
            self._check_permit(conn, run_id, probe)
            if conn.execute(
                "SELECT 1 FROM records WHERE kind='mock_attempt' AND ref=?", (run_id,)
            ).fetchone():
                raise SecurityError("Mock request budget consumed")
            self._store.put(conn, "mock_attempt", run_id, {"reserved": int(time.time())})

        def check_dispatch() -> None:
            with self._store.transaction() as conn:
                self._check_permit(conn, run_id, probe)

        try:
            result = _smoke(registry, probe, simulated_remaining, check_dispatch)
        except OrganizationScopeError:
            self._store.record_incident({"operation_id": _OP})
            raise SecurityError("Mock organization mismatch") from None
        with self._store.transaction() as conn:
            self._check_permit(conn, run_id, probe)
            self._store.put(
                conn,
                "mock_result",
                run_id,
                {
                    "probe": probe,
                    "result": result,
                    "recorded": int(time.time()),
                    "remaining": simulated_remaining - 1,
                    "attempt": self._store.get(conn, "mock_attempt", run_id),
                },
            )
        return result


def _smoke(
    registry: OperationRegistry,
    probe: dict[str, Any],
    remaining: int,
    check_dispatch: Callable[[], None],
) -> dict[str, Any]:
    cfg = SmartUpConfig.for_mock(
        tenant_id=probe["mock_tenant"],
        filial_id=probe["mock_filial"],
        base_url=MOCK_BASE_URL,
        max_requests=1,
        max_retries=0,
        quota_floor=_FLOOR,
    )
    provider = cfg.credential_provider
    if not isinstance(provider, MockCredentialProvider) or provider.is_live_credential:
        raise SecurityError("Mock credentials required")
    mock_auth = provider.get_authorization_header(MOCK_BASE_URL)
    fixture = registry.get(_OP).synthetic_response_example
    if not fixture or not isinstance(fixture.get("data"), list) or not fixture["data"]:
        raise SecurityError("Missing synthetic price type fixture")
    # Model exactly one row and a known synthetic quota. Leave the catalog untouched.
    example = {"count": 1, "data": fixture["data"][:1]}
    quota = parse_quota_state(
        {"limits": {"has_limit": "Y", "left_limit_quant": str(remaining - 1)}},
        quota_floor=_FLOOR,
    )

    def replay(request: httpx.Request) -> httpx.Response:
        if (
            request.method != "POST"
            or request.url != httpx.URL(MOCK_BASE_URL + _PATH)
            or request.headers.get("project_code") != probe["project"]
            or request.headers.get("filial_id") != probe["mock_filial"]
            or request.headers.get("Authorization") != mock_auth
            or canonical(json.loads(request.content)) != canonical(probe["body"])
        ):
            raise SecurityError("Mock smoke request mismatch")
        check_dispatch()
        return httpx.Response(200, json=example)

    with SmartUpClient.from_mock(replay, config=cfg, registry=registry) as client:
        response = client.execute_read(
            _OP,
            payload=probe["body"],
            max_pages=1,
            validation_mode=ContractValidationMode.STRICT_VERIFIED,
        )
    meta = response.verification
    if (
        meta.execution_mode != "mock"
        or meta.evidence_classification != "mock_observation"
        or meta.request_count != 1
        or meta.page_count != 1
        or meta.row_count != 1
        or not meta.envelope_valid
        or meta.field_contract_valid is not True
        or any(getattr(meta, k) != probe[k] for k in _HASHES)
    ):
        raise SecurityError("Unexpected mock observation")
    if quota.status not in (QuotaStatus.KNOWN_AVAILABLE, QuotaStatus.KNOWN_EXHAUSTED):
        raise SecurityError("Invalid simulated quota")
    return {
        **live_hold(),
        "execution": "offline_rehearsal",
        "operation": _OP,
        "smoke_mock_requests": meta.request_count,
        "live_requests": 0,
        "scope_confidence": meta.org_scope_confidence,
        "simulated_quota": quota.status.value,
        "stop_reason": "quota_floor"
        if quota.status == QuotaStatus.KNOWN_EXHAUSTED
        else "request_budget",
    }


def prepare_demo(
    service: OfflinePreflight,
    issuer: Ed25519PrivateKey,
    reviewer: Ed25519PrivateKey,
    admin: Ed25519PrivateKey,
) -> tuple[str, str]:
    """Create a disposable signed mock run for the two offline CLI rehearsals."""
    grant = service.issue("operator", issuer)
    run = service.capture(grant)
    service.review(
        run,
        expected_digest=service.inspect(run)["digest"],
        reviewer="reviewer",
        signer=reviewer,
        approve=True,
    )
    service.record_mock_decision(
        run,
        expected_digest=service.inspect_plan(run)["digest"],
        signer=admin,
        isolated=True,
        read_only=True,
        synthetic_only=True,
        approve=True,
    )
    service.countersign(run, signer=issuer)
    return run, grant.grant_id


def rehearse() -> dict[str, Any]:
    issuer, reviewer, admin = (Ed25519PrivateKey.generate() for _ in range(3))
    with tempfile.TemporaryDirectory() as tmp:
        store = VerificationStore(Path(tmp), encryption_key=Fernet.generate_key(), provision=True)
        service = OfflinePreflight(
            store,
            deployment_id="SYNTHETIC",
            tenant_id="SYN-VERIFY",
            filial_id="101",
            issuer=issuer.public_key(),
            operators=frozenset({"operator"}),
            reviewers={"reviewer": reviewer.public_key()},
            administrator=admin.public_key(),
        )
        run, grant_id = prepare_demo(service, issuer, reviewer, admin)
        before = store.load_incident()
        result = service.exercise(run, simulated_remaining=21)
        service.revoke(grant_id, issuer)
        if (
            before != store.load_incident()
            or result["phase3b_ready"] is not False
            or result["activation_eligible"] is not False
            or result["stop_reason"] != "quota_floor"
        ):
            raise SecurityError("Live suspension invariant failed")
        return result


def main(argv: Sequence[str] | None = None) -> int:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    try:
        print(json.dumps(rehearse(), sort_keys=True, indent=2))
    except (SecurityError, SmartUpError, OSError):
        print(json.dumps({**live_hold(), "execution": "blocked"}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
