"""Signed follow-up to the Phase 3B mock smoke test. No network or live clearance."""

from __future__ import annotations

import argparse
import json
import sqlite3
import tempfile
import time
from collections import Counter
from collections.abc import Sequence
from functools import partial
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from smartup.deployment import _digest, _verify
from smartup.models import OperationRisk
from smartup.offline_verification import _check_read, mock_probe_digest
from smartup.phase3b import _FLOOR, _HASHES, _OP, OfflinePreflight, _probe, prepare_demo
from smartup.read_verifier import BOUNDED_PROBE_REGISTRY
from smartup.readiness import live_hold
from smartup.sdk import OperationRegistry, SmartUpError
from smartup.sdk.generated_contracts import OPERATION_CONTRACT_INDEX
from smartup.security import SecurityError
from smartup.verification_store import VerificationStore, canonical

_COMPANY_FEEDS = frozenset({"v2_order_list", "v2_order_products_list"})
# Each signature covers the previous signatures, the exact plan and its smoke evidence.
_STEPS = ("smoke_review", "campaign_admin", "campaign_issuer", "result_review")


def _inventory(registry: OperationRegistry) -> set[str]:
    reads = registry.list_operations(risk=OperationRisk.READ)
    ids = {op.id for op in reads}
    indexed = {k for k, v in OPERATION_CONTRACT_INDEX.items() if v["risk"] == "read"}
    if (
        len(ids) != 54
        or len(reads) != len(ids)
        or ids != indexed
        or ids != set(BOUNDED_PROBE_REGISTRY)
        or any(
            not op.official_verified or BOUNDED_PROBE_REGISTRY[op.id].operation_id != op.id
            for op in reads
        )
    ):
        raise SecurityError("Unexpected mock campaign inventory")
    return ids


def _manifest(
    registry: OperationRegistry,
    operations: list[str],
    company_feeds: bool,
    report: dict[str, Any],
) -> list[dict[str, Any]]:
    eligible = _inventory(registry) - {_OP}
    if (
        not operations
        or len(operations) != len(set(operations))
        or not set(operations) <= eligible
        or type(company_feeds) is not bool
    ):
        raise SecurityError("Select distinct documented follow-up reads only")
    baseline = {row["operation_id"]: row for row in report["records"]}
    if set(baseline) != eligible | {_OP} or len(report["records"]) != 54:
        raise SecurityError("Incomplete reviewed inventory")
    entries = []
    for name in operations:
        op = registry.get(name)
        scope = registry.org_scope_model(name).value
        if not company_feeds and (name in _COMPANY_FEEDS or scope == "multi_filial_company_stream"):
            raise SecurityError("Company-wide fixtures require explicit mock opt-in")
        row = baseline[name]
        index = OPERATION_CONTRACT_INDEX[name]
        hashes = dict(zip(_HASHES, registry.contract_hashes(name), strict=True))
        if (
            row["status"] != "passed"
            or row["org_scope_model"] != scope
            or any(row.get(k) != v or index.get(k) != v for k, v in hashes.items())
            or row.get("mock_probe_digest") != mock_probe_digest(op)
        ):
            raise SecurityError("Reviewed campaign probe changed")
        entries.append(
            {
                "operation_id": name,
                "project": index["project_code"],
                "scope": scope,
                "mock_probe_digest": row["mock_probe_digest"],
                **hashes,
            }
        )
    return entries


class OfflineCampaign(OfflinePreflight):
    """One signed, non-resumable follow-up batch for a reviewed synthetic run."""

    def stage(self, run: str, operations: Sequence[str], *, company_feeds: bool = False) -> None:
        registry = OperationRegistry.from_default()
        probe = _probe(registry)
        with self._store.transaction() as conn:
            self._check_marker(conn)
            self._check_permit(conn, run, probe)
            parent = self._approved_run(conn, run)
            smoke = self._store.get(conn, "mock_result", run)
            if (
                smoke["probe"] != probe
                or smoke["attempt"] != self._store.get(conn, "mock_attempt", run)
                or smoke["result"]["stop_reason"] != "request_budget"
                or smoke["result"]["live_requests"] != 0
                or smoke["result"]["phase3b_ready"] is not False
                or smoke["result"]["smoke_mock_requests"] != 1
            ):
                raise SecurityError("Successful mock smoke with available quota required")
            entries = _manifest(registry, list(operations), company_feeds, parent["report"])
            if smoke["remaining"] - len(entries) < _FLOOR:
                raise SecurityError("Insufficient signed mock budget")
            plan = {
                "purpose": "phase3b.mock-campaign.v1",
                "source": self._plan(conn, run, probe),
                "smoke": smoke,
                "company_feeds": company_feeds,
                "operations": entries,
                "max_requests": len(entries),
                "max_pages": 1,
                "max_retries": 0,
                "quota_floor": _FLOOR,
            }
            self._store.put(conn, "campaign", run, plan)

    def _snapshot(
        self,
        conn: sqlite3.Connection,
        run: str,
        registry: OperationRegistry,
        step: str,
        *,
        check_inventory: bool = True,
    ) -> dict[str, Any]:
        """Rebuild the exact evidence and verify all preceding signatures in order."""
        self._check_marker(conn)
        probe = _probe(registry)
        self._check_permit(conn, run, probe)
        plan = self._store.get(conn, "campaign", run)
        smoke = self._store.get(conn, "mock_result", run)
        if (
            plan["source"] != self._plan(conn, run, probe)
            or plan["smoke"] != smoke
            or smoke["attempt"] != self._store.get(conn, "mock_attempt", run)
        ):
            raise SecurityError("Changed campaign or smoke evidence")
        if check_inventory:
            selected = [row["operation_id"] for row in plan["operations"]]
            report = self._run(conn, run)["report"]
            if _manifest(registry, selected, plan["company_feeds"], report) != plan["operations"]:
                raise SecurityError("Stale campaign manifest")
        evidence = {"plan": plan}
        for name in _STEPS:
            if name == "result_review":
                if step == "dispatch":
                    break
                attempt = self._store.get(conn, "campaign_attempt", run)
                results = self._store.get(conn, "campaign_results", run)
                baseline = {r["operation_id"]: r for r in self._run(conn, run)["report"]["records"]}
                if (
                    attempt["digest"] != _digest(evidence)
                    or results["records"]
                    != [baseline[e["operation_id"]] for e in plan["operations"]]
                    or results["remaining"] != smoke["remaining"] - plan["max_requests"]
                ):
                    raise SecurityError("Invalid campaign results")
                evidence["attempt"] = attempt
                evidence["results"] = results
            if step == name:
                break
            record = self._store.get(conn, name, run)
            claims = record["claims"]
            if name == "campaign_admin":
                key = self._administrator
            elif name == "campaign_issuer":
                key = self._issuer
            else:
                key = self._reviewer(claims["reviewer"])
            _verify(key, bytes.fromhex(record["signature"]), claims)
            if (
                claims["purpose"] != "phase3b.mock." + name
                or claims["approved"] is not True
                or claims["digest"] != _digest(evidence)
            ):
                raise SecurityError("Missing matching campaign approval")
            evidence[name] = record
        return evidence

    def inspect_step(self, run: str, step: str) -> dict[str, Any]:
        """Private inspection only. The digest includes every preceding decision."""
        if step not in _STEPS:
            raise SecurityError("Unknown campaign step")
        registry = OperationRegistry.from_default()
        with self._store.transaction() as conn:
            evidence = self._snapshot(conn, run, registry, step)
            return {"evidence": evidence, "digest": _digest(evidence)}

    def decide(
        self,
        run: str,
        step: str,
        *,
        expected_digest: str,
        signer: Ed25519PrivateKey,
        approve: bool,
        reviewer: str = "",
    ) -> None:
        if step not in _STEPS or type(approve) is not bool:
            raise SecurityError("Explicit campaign decision required")
        if step == "campaign_admin":
            key = self._administrator
        elif step == "campaign_issuer":
            key = self._issuer
        else:
            key = self._reviewer(reviewer)
        registry = OperationRegistry.from_default()
        with self._store.transaction() as conn:
            evidence = self._snapshot(conn, run, registry, step)
            if _digest(evidence) != expected_digest:
                raise SecurityError("Campaign snapshot mismatch")
            claims = {
                "purpose": "phase3b.mock." + step,
                "digest": expected_digest,
                "approved": approve,
                "reviewer": reviewer,
                "recorded": int(time.time()),
            }
            signature = signer.sign(canonical(claims))
            _verify(key, signature, claims)
            self._store.put(conn, step, run, {"claims": claims, "signature": signature.hex()})

    def execute_campaign(self, run: str) -> None:
        """Reserve the batch once. Any interruption requires a fresh run and decisions."""
        registry = OperationRegistry.from_default()
        with self._store.transaction() as conn:
            signed = self._snapshot(conn, run, registry, "dispatch")
            plan = signed["plan"]
            attempt = {"digest": _digest(signed), "reserved": int(time.time())}
            self._store.put(conn, "campaign_attempt", run, attempt)
            baseline = {r["operation_id"]: r for r in self._run(conn, run)["report"]["records"]}

        def check(conn: sqlite3.Connection) -> None:
            current = self._snapshot(conn, run, registry, "dispatch", check_inventory=False)
            if (
                _digest(current) != attempt["digest"]
                or self._store.get(conn, "campaign_attempt", run) != attempt
            ):
                raise SecurityError("Campaign authorization changed")

        def dispatch(expected: str, actual: str) -> None:
            if expected != actual:
                raise SecurityError("Bounded mock request changed")
            with self._store.transaction() as conn:
                check(conn)

        rows: list[dict[str, Any]] = []
        remaining = plan["smoke"]["remaining"]
        for entry in plan["operations"]:
            if remaining <= _FLOOR or len(rows) >= plan["max_requests"]:
                raise SecurityError("Campaign budget exhausted")
            name = entry["operation_id"]
            with self._store.transaction() as conn:
                check(conn)
            row = _check_read(
                registry,
                registry.get(name),
                before_dispatch=partial(dispatch, entry["mock_probe_digest"]),
            )
            if row.get("reason") == "organization_mismatch":
                self._store.record_incident({"operation_id": name})
                raise SecurityError("Campaign organization mismatch")
            if row["status"] != "passed" or row != baseline[name]:
                raise SecurityError("Campaign stopped on failed or changed observation")
            remaining -= 1
            rows.append(row)
        with self._store.transaction() as conn:
            check(conn)
            self._store.put(
                conn,
                "campaign_results",
                run,
                {
                    "records": rows,
                    "remaining": remaining,
                    "recorded": int(time.time()),
                },
            )

    def assess_campaign(self, run: str) -> dict[str, Any]:
        """Read signed private records. No rehearsal can grant operational readiness."""
        hold = {**live_hold(), "offline_campaign": "blocked"}
        try:
            registry = OperationRegistry.from_default()
            with self._store.transaction() as conn:
                evidence = self._snapshot(conn, run, registry, "complete")
        except (SecurityError, SmartUpError, OSError):
            return hold
        results = evidence["results"]
        rows = results["records"]
        return {
            **hold,
            "offline_campaign": "passed",
            "live_requests": 0,
            "smoke_mock_requests": 1,
            "follow_up_mock_requests": len(rows),
            "documented_reads_covered": 1 + len(rows),
            "follow_up_scope": dict(Counter(r["org_scope_confidence"] for r in rows)),
            "follow_up_pagination": dict(Counter(r["pagination"] for r in rows)),
            "stop_reason": "quota_floor" if results["remaining"] == _FLOOR else "request_budget",
        }


def rehearse() -> dict[str, Any]:
    issuer, reviewer, admin = (Ed25519PrivateKey.generate() for _ in range(3))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        store = VerificationStore(root, encryption_key=Fernet.generate_key(), provision=True)
        marker = root / "synthetic-marker.json"
        before = store.load_incident()
        marker.write_bytes(canonical(before))
        service = OfflineCampaign(
            store,
            deployment_id="SYNTHETIC",
            tenant_id="SYN-VERIFY",
            filial_id="101",
            issuer=issuer.public_key(),
            operators=frozenset({"operator"}),
            reviewers={"reviewer": reviewer.public_key()},
            administrator=admin.public_key(),
            rehearsal_marker=marker,
        )
        run, grant = prepare_demo(service, issuer, reviewer, admin)
        service.exercise(run, simulated_remaining=_FLOOR + 54)
        operations = sorted(_inventory(OperationRegistry.from_default()) - {_OP})
        service.stage(run, operations, company_feeds=True)
        for step, signer in zip(_STEPS, (reviewer, admin, issuer, reviewer), strict=True):
            if step == "result_review":
                service.execute_campaign(run)
            service.decide(
                run,
                step,
                signer=signer,
                expected_digest=service.inspect_step(run, step)["digest"],
                approve=True,
                reviewer="reviewer" if signer is reviewer else "",
            )
        result = service.assess_campaign(run)
        service.revoke(grant, issuer)
        if (
            service.assess_campaign(run)["offline_campaign"] != "blocked"
            or before != store.load_incident()
            or result.get("documented_reads_covered") != 54
            or result["phase3b_ready"] is not False
        ):
            raise SecurityError("Invalid campaign rehearsal")
        return result


def main(argv: Sequence[str] | None = None) -> int:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    try:
        result = rehearse()
    except (SecurityError, SmartUpError, OSError):
        result = {**live_hold(), "offline_campaign": "blocked"}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["offline_campaign"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
