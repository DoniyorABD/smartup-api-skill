"""Phase 3A. Replay synthetic fixtures without touching any operator resources."""

import json
import socket
from unittest.mock import Mock

import httpx
import pytest

from smartup import offline_verification as offline
from smartup.sdk import OperationRegistry, PaginationError, SmartUpClient, SmartUpConfig


def test_all_reads_are_deterministic_offline_and_non_promotable(monkeypatch, tmp_path, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("Offline verification attempted network access")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", forbidden)
    incident = tmp_path / "suspended.json"
    incident.write_text('{"suspended":true}', encoding="utf-8")
    monkeypatch.setenv("SMARTUP_INCIDENT_STATE_PATH", str(incident))
    monkeypatch.setenv("SMARTUP_LIVE_TESTS", "1")
    monkeypatch.setenv("SMARTUP_PASSWORD", "fixture-only-canary")
    monkeypatch.setenv("SMARTUP_BASE_URL", "https://untrusted.invalid")
    assert offline.main(["--json"]) == 0
    output = capsys.readouterr().out
    report = json.loads(output)
    assert report == offline.run_offline_verification()
    assert report["evidence_classification"] == "mock_observation"
    assert report["activation_eligible"] is False
    assert report["summary"] == {"passed": 54, "failed": 0, "skipped": 0}
    assert incident.read_text(encoding="utf-8") == '{"suspended":true}'
    for value in ("fixture-only-canary", "SYN-VERIFY", "SYN-PERSON", "Authorization"):
        assert value not in output
    rows = {row["operation_id"]: row for row in report["records"]}
    assert set(rows) == set(offline.BOUNDED_PROBE_REGISTRY)
    assert not ({"order_import", "staff_export"} & rows.keys())
    assert rows["v2_order_list"]["pagination"] == "incomplete_budget"
    assert rows["order_export"]["org_scope_confidence"] == "header_only_unverified"
    for key, row in rows.items():
        assert row["row_count"] > 0
        for field in offline._HASH_FIELDS:
            assert row[field] == offline.OPERATION_CONTRACT_INDEX[key][field]


@pytest.mark.parametrize("guard", ["activation", "missing_probe", "extra_write", "wrong_probe"])
def test_unsafe_inventory_blocked_before_client_construction(monkeypatch, guard, capsys):
    if guard == "activation":
        monkeypatch.setattr(offline.catalog, "ALPHA_RUNTIME_ACTIVATION_ENABLED", True)
    elif guard == "missing_probe":
        monkeypatch.delitem(offline.BOUNDED_PROBE_REGISTRY, "v2_order_list")
    elif guard == "wrong_probe":
        monkeypatch.setitem(
            offline.BOUNDED_PROBE_REGISTRY,
            "price_type",
            offline.BOUNDED_PROBE_REGISTRY["v2_order_list"],
        )
    else:
        monkeypatch.setitem(
            offline.BOUNDED_PROBE_REGISTRY,
            "order_import",
            offline.BOUNDED_PROBE_REGISTRY["v2_order_list"],
        )
    client = Mock(side_effect=AssertionError("unexpected client"))
    monkeypatch.setattr(SmartUpClient, "from_mock", client)
    assert offline.main(["--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "blocked" and report["records"] == []
    client.assert_not_called()


def test_drift_and_invalid_rows_fail_without_disclosing_values(monkeypatch, capsys):
    registry = OperationRegistry.from_default()
    monkeypatch.setattr(OperationRegistry, "from_default", lambda: registry)
    index = offline.OPERATION_CONTRACT_INDEX["price_type"]
    monkeypatch.setitem(index, "request_contract_hash", "stale")
    response = registry.get("v2_inventory_list").synthetic_response_example
    response["data"] = ["private-fixture-canary"]
    assert offline.main(["--json"]) == 1
    raw = capsys.readouterr().out
    assert "private-fixture-canary" not in raw
    rows = {r["operation_id"]: r for r in json.loads(raw)["records"]}
    assert rows["price_type"]["changed"] == ["request_contract_hash"]
    assert not registry.get_lifecycle_summary("price_type").mock_tested
    assert rows["v2_inventory_list"]["reason"] == "ResponseValidationError"
    assert not any(o.live_verified or o.enabled for o in registry.catalog.operations)


def test_branch_mismatch_halts_remaining_reads_without_persisting_incident(monkeypatch):
    registry = OperationRegistry.from_default()
    monkeypatch.setattr(OperationRegistry, "from_default", lambda: registry)
    response = registry.get("v2_order_list").synthetic_response_example
    response["data"][0]["filial_id"] = "987654321"
    report = offline.run_offline_verification()
    assert report["status"] == "failed"
    assert "987654321" not in json.dumps(report)
    records = report["records"]
    pos = next(i for i, row in enumerate(records) if row["operation_id"] == "v2_order_list")
    assert records[pos]["reason"] == "organization_mismatch"
    assert report["summary"]["skipped"] > 0
    for row in records[pos + 1 :]:
        assert row["status"] == "skipped"
        assert not registry.get_lifecycle_summary(row["operation_id"]).mock_tested


def test_mock_probe_rejects_wrong_project_routing(monkeypatch):
    registry = OperationRegistry.from_default()
    monkeypatch.setitem(offline.OPERATION_CONTRACT_INDEX["price_type"], "project_code", "wrong")
    record = offline._check_read(registry, registry.get("price_type"))
    assert record["reason"] == "RequestValidationError"


def test_tenant_switch_stops_before_second_mock_dispatch():
    # Same branch ID in different tenants must not authorize cross-tenant continuation.
    mock = Mock(
        return_value=httpx.Response(
            200, json={"data": [{"deal_id": "1", "filial_id": "101"}], "meta": {"next_cursor": "2"}}
        )
    )
    first = SmartUpConfig.for_mock(tenant_id="SYN-A", filial_id="101")
    second = SmartUpConfig.for_mock(tenant_id="SYN-B", filial_id="101")
    with SmartUpClient.from_mock(mock, config=first) as a:
        token = a.execute_read("v2_order_list", payload={}, max_pages=1).pagination.continuation
    with (
        SmartUpClient.from_mock(mock, config=second) as b,
        pytest.raises(PaginationError, match="scope_digest"),
    ):
        b.execute_read("v2_order_list", payload={}, continuation=token)
    mock.assert_called_once()
