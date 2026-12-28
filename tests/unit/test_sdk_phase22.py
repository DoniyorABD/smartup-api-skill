"""Phase 2.2 regressions F-2-11 through F-2-18, using only synthetic data."""

import asyncio
import json
import subprocess
import sys
from dataclasses import replace
from unittest.mock import patch

import httpx
import pytest

from smartup.sdk import (
    AsyncSmartUpClient,
    ConfigurationError,
    ContinuationState,
    InMemorySyncStorage,
    OrganizationScopeError,
    PaginationError,
    ResponseValidationError,
    SmartUpClient,
    SmartUpConfig,
    SqliteSyncStorage,
    SynchronizationEngine,
)

OP = "v2_order_list"
CFG = SmartUpConfig.for_mock(tenant_id="A", filial_id="101")
ROW = {"filial_id": "101", "deal_id": "1", "total_amount": "9.25"}


def page(rows, cursor="-1"):
    return httpx.Response(200, json={"data": rows, "meta": {"next_cursor": cursor}})


@pytest.mark.parametrize("bad_rows", [[None], [ROW, "invalid"]])
def test_malformed_snapshot_cannot_erase_verified_data(tmp_path, bad_rows):
    storage = SqliteSyncStorage(tmp_path / "orders.db")
    responses = iter([page([ROW]), page(bad_rows)])
    with SmartUpClient.from_mock(lambda _: next(responses), config=CFG) as client:
        engine = SynchronizationEngine(client, storage)
        first = engine.sync_stream(OP)
        assert first.reconciliation.reconciled
        with pytest.raises(ResponseValidationError):
            engine.sync_stream(OP, start_new_generation=True)
        target = storage.load_target_records(
            tenant_id="A", stream_name=OP, authorized_filial_ids=frozenset({"101"})
        )
        assert ("101", "1") in target
        assert storage.load_active_generation(tenant_id="A", filial_id="101", stream_name=OP) == 1


@pytest.mark.parametrize("strict", [True, False])
def test_partial_branch_mapping_rejects_conflict(strict):
    cfg = SmartUpConfig.for_mock(
        tenant_id="A",
        filial_id="101",
        allowed_filial_ids={"101", "102"},
        strict_single_branch=strict,
        filial_code_map={"102": "BRANCH-B"},
    )
    row = dict(ROW, filial_code="BRANCH-B")
    with (
        SmartUpClient.from_mock(lambda _: page([row]), config=cfg) as client,
        pytest.raises(OrganizationScopeError),
    ):
        client.execute_read(OP, payload={})

    async def check_async():
        async with AsyncSmartUpClient.from_mock(lambda _: page([row]), config=cfg) as client:
            with pytest.raises(OrganizationScopeError):
                await client.execute_read(OP, payload={})

    asyncio.run(check_async())


def test_completed_checkpoint_does_not_certify_changed_filters():
    with SmartUpClient.from_mock(lambda _: page([ROW]), config=CFG) as client:
        engine = SynchronizationEngine(client, InMemorySyncStorage())
        assert engine.sync_stream(OP, payload={"deal_ids": [1]}).reconciliation.reconciled
        with pytest.raises(PaginationError, match="filter"):
            engine.sync_stream(OP, payload={"deal_ids": [2]})
        with pytest.raises(PaginationError, match="different operation"):
            engine.sync_stream("v2_inventory_list", stream_name=OP)
        assert engine.sync_stream(OP, payload={"deal_ids": [1]}).run_outcome == "no_op_resume"
        assert (
            engine.sync_stream(
                OP, payload={"deal_ids": [2]}, start_new_generation=True
            ).pages_fetched
            == 1
        )


def test_default_continuation_binds_tenant():
    with SmartUpClient.from_mock(lambda _: page([ROW], "2"), config=CFG) as a:
        token = a.execute_read(OP, payload={}, max_pages=1).pagination.continuation
        assert token is not None and token.scope_digest
        for missing in ("scope_digest", "filter_hash", "contract_hash"):
            with pytest.raises(PaginationError, match=missing):
                a.execute_read(OP, payload={}, continuation=replace(token, **{missing: ""}))
    other = SmartUpConfig.for_mock(tenant_id="B", filial_id="101")
    with SmartUpClient.from_mock(lambda _: page([ROW]), config=other) as b:
        for digest in ("", token.scope_digest):
            with pytest.raises(PaginationError, match="scope_digest"):
                b.execute_read(OP, payload={}, continuation=token, scope_digest=digest)
        assert b.quota_manager.requests_used == 0


def test_short_offset_page_cannot_skip_rows():
    items = [{"code": str(i)} for i in range(3)]
    offsets = []

    def handler(req):
        offset = json.loads(req.content)["offset"]
        offsets.append(offset)
        return httpx.Response(200, json={"count": 3, "data": items[offset : offset + 1]})

    with SmartUpClient.from_mock(handler, config=CFG) as client:
        result = client.execute_read("price_type", payload={}, page_size=2, max_pages=5)
        assert result.completed
        assert list(result.raw_rows) == items
        assert offsets == [0, 1, 2]


def test_resume_can_progress_through_clipped_pages():
    rows = [dict(ROW, deal_id=str(i), extra=str(i)) for i in range(3)]
    with SmartUpClient.from_mock(lambda _: page(rows), config=CFG) as client:
        token = None
        for i in range(3):
            read = client.execute_read(OP, payload={}, max_rows=1, continuation=token)
            assert read.raw_rows == (rows[i],)
            assert read.rows[0]["deal_id"] == str(i)
            assert read.unexpected_fields[0]["extra"] == str(i)
            assert read.completed == (i == 2)
            token = ContinuationState.from_json(read.pagination.continuation.to_json())
        assert not token.partial_page_consumed


def test_changed_partial_page_rejected():
    rows = [ROW, dict(ROW, deal_id="2")]
    with SmartUpClient.from_mock(lambda _: page(rows), config=CFG) as client:
        first = client.execute_read(OP, payload={}, max_rows=1)
        rows.reverse()
        with pytest.raises(PaginationError, match="Partial page changed"):
            client.execute_read(OP, payload={}, continuation=first.pagination.continuation)


def test_offset_resume_counts_prefix_once():
    rows = [{"code": str(i)} for i in range(4)]
    offsets = []

    def handler(req):
        offset = json.loads(req.content)["offset"]
        offsets.append(offset)
        return httpx.Response(200, json={"count": 4, "data": rows[offset : offset + 3]})

    with SmartUpClient.from_mock(handler, config=CFG) as client:
        first = client.execute_read("price_type", payload={}, max_rows=2, page_size=3)
        rest = client.execute_read(
            "price_type", payload={}, page_size=3, continuation=first.pagination.continuation
        )
        assert rest.completed
        assert first.raw_rows + rest.raw_rows == tuple(rows)
        assert offsets == [0, 0, 3]


def test_sqlite_lock_remains_exclusive(tmp_path):
    a = SqliteSyncStorage(tmp_path / "leases.db")
    b = SqliteSyncStorage(tmp_path / "leases.db")
    key = dict(tenant_id="A", filial_id="101", stream_name=OP, timeout_seconds=0.1)
    with (
        patch("smartup.sdk.sync_engine.time.time", return_value=1000) as clock,
        a.acquire_stream_lock(**key),
    ):
        clock.return_value = 1301
        with pytest.raises(ConfigurationError), b.acquire_stream_lock(**key):
            pass
        with b.acquire_stream_lock(**{**key, "stream_name": "independent"}):
            pass
    with b.acquire_stream_lock(**key):
        pass


def test_reopen_does_not_promote_failed_first_publication(tmp_path):
    path = tmp_path / "restart.db"
    key = dict(tenant_id="A", filial_id="101", stream_name=OP)
    storage = SqliteSyncStorage(path)
    with SmartUpClient.from_mock(lambda _: page([ROW]), config=CFG) as client:
        engine = SynchronizationEngine(client, storage)
        with pytest.raises(RuntimeError, match="Simulated mid-publication"):
            engine.sync_stream(OP, simulate_failure_during_publication=True)
    assert storage.load_active_generation(**key) is None
    reopened = SqliteSyncStorage(path)
    assert not reopened.load_checkpoint(**key).published
    assert reopened.load_active_generation(**key) is None

    with SmartUpClient.from_mock(lambda _: page([ROW]), config=CFG) as client:
        retried = SynchronizationEngine(client, reopened).sync_stream(OP, start_new_generation=True)
    assert retried.reconciliation.reconciled
    assert SqliteSyncStorage(path).load_active_generation(**key) == retried.sync_generation


def test_sqlite_stream_lock_released_on_worker_exit(tmp_path):
    db = tmp_path / "worker.db"
    worker = """
import os
import sys
from smartup.sdk import SqliteSyncStorage
with SqliteSyncStorage(sys.argv[1]).acquire_stream_lock(
    tenant_id="A", filial_id="101", stream_name="v2_order_list"
):
    os._exit(0)
"""
    subprocess.run(  # noqa: S603
        [sys.executable, "-c", worker, str(db)], check=True, timeout=30
    )
    with SqliteSyncStorage(db).acquire_stream_lock(
        tenant_id="A", filial_id="101", stream_name=OP, timeout_seconds=0.2
    ):
        pass
