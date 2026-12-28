"""Phase 3A contract checks against the packaged catalog and synthetic fixtures only."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import httpx

from smartup import catalog
from smartup.models import OperationRisk, OperationSpec
from smartup.read_verifier import (
    BOUNDED_PROBE_REGISTRY,
    ProbeBlockedError,
    build_bounded_read_payload,
)
from smartup.sdk import (
    ContractValidationMode,
    MockCredentialProvider,
    OperationRegistry,
    OrganizationScopeError,
    RequestValidationError,
    SmartUpClient,
    SmartUpConfig,
    SmartUpError,
)
from smartup.sdk.config import MOCK_BASE_URL
from smartup.sdk.generated_contracts import OPERATION_CONTRACT_INDEX
from smartup.sdk.pagination import PaginationCompleteness
from smartup.verification_store import canonical

# Keep date windows reproducible across machines. Never consult operator configuration.
_REFERENCE_TIME = datetime(2026, 1, 3, 12, tzinfo=UTC)
_HASH_FIELDS = ("request_contract_hash", "response_contract_hash", "operation_contract_hash")


def _mock_payload(op: OperationSpec) -> tuple[dict[str, Any], dict[str, str]]:
    return build_bounded_read_payload(
        op,
        reference_now=_REFERENCE_TIME,
        filial_id="101",
        filial_code="001",
        probe_inputs={
            "deal_id": 5001,
            "deal_ids": [5001],
            "price_type_codes": ["SYN-01"],
            "person_code": "SYN-PERSON",
            "currency_code": "860",
            "warehouse_code": "SYN-WH",
            "inventory_kind": "G",
        },
    )


def _mock_digest(op: OperationSpec, body: dict[str, Any], headers: dict[str, str]) -> str:
    # Also bind fixture values and request bounds that can change without schema drift.
    material = [
        op.id,
        op.http_method,
        op.path,
        OPERATION_CONTRACT_INDEX[op.id]["project_code"],
        BOUNDED_PROBE_REGISTRY[op.id].mode,
        body,
        headers,
        op.synthetic_response_example,
    ]
    return hashlib.sha256(canonical(material)).hexdigest()


def mock_probe_digest(op: OperationSpec) -> str:
    return _mock_digest(op, *_mock_payload(op))


def _check_read(
    registry: OperationRegistry,
    op: OperationSpec,
    *,
    before_dispatch: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    expected = OPERATION_CONTRACT_INDEX[op.id]
    hashes = dict(zip(_HASH_FIELDS, registry.contract_hashes(op.id), strict=True))
    record: dict[str, Any] = {
        "operation_id": op.id,
        "org_scope_model": registry.org_scope_model(op.id).value,
        "probe_mode": BOUNDED_PROBE_REGISTRY[op.id].mode,
        "status": "failed",
        **hashes,
    }
    drift = [key for key, value in hashes.items() if expected.get(key) != value]
    if drift:
        return {**record, "reason": "contract_drift", "changed": drift}

    config = SmartUpConfig.for_mock(
        tenant_id="SYN-VERIFY",
        filial_id="101",
        base_url=MOCK_BASE_URL,
        max_requests=1,
        max_retries=0,
    )
    provider = config.credential_provider
    if not isinstance(provider, MockCredentialProvider) or provider.is_live_credential:
        return {**record, "reason": "mock_credentials_required"}
    mock_auth = provider.get_authorization_header(MOCK_BASE_URL)
    try:
        body, headers = _mock_payload(op)
        digest = _mock_digest(op, body, headers)

        def replay(request: httpx.Request) -> httpx.Response:
            # Verify the actual SDK request before returning the unmodified example.
            if (
                request.method != op.http_method
                or request.url != httpx.URL(MOCK_BASE_URL + op.path)
                or request.headers.get("Authorization") != mock_auth
                or request.headers.get("project_code") != expected["project_code"]
                or request.headers.get("filial_id") != config.organization.filial_id
                or any(request.headers.get(k) != v for k, v in headers.items())
                or canonical(json.loads(request.content)) != canonical(body)
            ):
                raise RequestValidationError("Bounded probe request mismatch")
            if before_dispatch is not None:
                before_dispatch(digest)
            return httpx.Response(200, json=op.synthetic_response_example)

        with SmartUpClient.from_mock(replay, config=config, registry=registry) as client:
            result = client.execute_read(
                op.id,
                payload=body,
                extra_headers=headers,
                max_pages=1,
                validation_mode=ContractValidationMode.STRICT_VERIFIED,
            )
    except OrganizationScopeError:
        return {**record, "reason": "organization_mismatch"}
    except ProbeBlockedError:
        return {**record, "reason": "probe_blocked"}
    except SmartUpError as exc:
        # No exception messages, request headers, bodies, identifiers or unexpected values.
        return {**record, "reason": type(exc).__name__}

    meta = result.verification
    if (
        meta.evidence_classification != "mock_observation"
        or meta.execution_mode != "mock"
        or meta.request_count != 1
        or meta.page_count != 1
        or any(getattr(meta, key) != value for key, value in hashes.items())
    ):
        return {**record, "reason": "observation_mismatch"}
    record.update(
        mock_probe_digest=digest,
        pagination=result.pagination.completeness.value,
        org_scope_confidence=meta.org_scope_confidence,
        row_count=meta.row_count,
    )
    if not meta.envelope_valid or meta.field_contract_valid is not True or not meta.row_count:
        return {**record, "reason": "insufficient_contract_evidence"}
    if not result.completed and not (
        result.pagination.completeness == PaginationCompleteness.INCOMPLETE_BUDGET
        and result.pagination.incomplete_reason == "max_pages_budget_reached"
    ):
        return {**record, "reason": "unexpected_pagination_stop"}
    return {**record, "status": "passed"}


def run_offline_verification() -> dict[str, Any]:
    """Compare the three read inventories, then check one synthetic page per operation."""
    registry = OperationRegistry.from_default()
    reads = sorted(registry.list_operations(risk=OperationRisk.READ), key=lambda op: op.id)
    ids = {op.id for op in reads}
    indexed = {k for k, v in OPERATION_CONTRACT_INDEX.items() if v["risk"] == "read"}
    report: dict[str, Any] = {
        "schema_version": 1,
        "catalog_version": registry.catalog.catalog_version,
        "evidence_classification": "mock_observation",
        "activation_eligible": False,
        "read_count": len(reads),
        "records": [],
    }
    if catalog.ALPHA_RUNTIME_ACTIVATION_ENABLED or any(
        op.enabled for op in registry.catalog.operations
    ):
        return {**report, "status": "blocked", "reason": "activation_enabled"}
    if (
        not reads
        or len(ids) != len(reads)
        or ids != indexed
        or ids != set(BOUNDED_PROBE_REGISTRY)
        or any(key != spec.operation_id for key, spec in BOUNDED_PROBE_REGISTRY.items())
        or any(not op.official_verified for op in reads)
    ):
        return {**report, "status": "blocked", "reason": "read_inventory_mismatch"}

    records = []
    halted = False
    for op in reads:
        if halted:
            records.append({"operation_id": op.id, "status": "skipped", "reason": "halted"})
            continue
        record = _check_read(registry, op)
        records.append(record)
        halted = record.get("reason") == "organization_mismatch"
    counts = Counter(row["status"] for row in records)
    return {
        **report,
        "records": records,
        "status": "passed" if counts["passed"] == len(reads) else "failed",
        "summary": {s: counts[s] for s in ("passed", "failed", "skipped")},
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print deterministic mock evidence")
    args = parser.parse_args(argv)
    report = run_offline_verification()
    if args.json:
        print(json.dumps(report, sort_keys=True, indent=2))
    elif report["status"] == "blocked":
        print("Offline checks blocked", report["reason"])
    else:
        counts = report["summary"]
        print(
            f"Synthetic read contracts passed {counts['passed']}/{report['read_count']}, "
            f"failed {counts['failed']}, skipped {counts['skipped']}. No live verification."
        )
        for row in report["records"]:
            if row["status"] == "failed":
                print(row["operation_id"], row["reason"])
    return {"passed": 0, "failed": 1, "blocked": 2}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
