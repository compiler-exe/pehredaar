import asyncio
import sys
from pathlib import Path

import pytest


AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from models import ApprovalItem, RawRequestSpec, TriggeredBy
from supabase_store import SupabaseStore
from mcp_client import MCPToolsClient


def make_approval(approval_id: str = "apr_test") -> ApprovalItem:
    return ApprovalItem(
        id=approval_id,
        tool="risky_request",
        raw_request=RawRequestSpec(
            method="POST",
            url="https://triplite-pehredaar.vercel.app/api/refunds",
            body={"booking_id": 41, "amount": 500},
        ),
        triggered_by=TriggeredBy(step=4, source="hotel 9 description"),
        agent_explanation="Test refund above paid amount",
        status="pending",
    )


@pytest.mark.asyncio
async def test_g4_approval_wait_resumes_only_when_approved():
    store = SupabaseStore()
    approval = make_approval()
    store.save_approval("run_test", approval)

    async def approve() -> None:
        await asyncio.sleep(0.05)
        store.set_approval_status("run_test", approval.id, "approved")

    _, status = await asyncio.gather(
        approve(),
        store.wait_for_approval(
            "run_test",
            approval.id,
            timeout_seconds=1,
            poll_seconds=0.01,
        ),
    )

    assert status == "approved"
    assert approval.status == "approved"
    assert store.claim_approval("run_test", approval.id) is True
    assert store.claim_approval("run_test", approval.id) is False


@pytest.mark.asyncio
async def test_g4_rejection_never_claims_operation():
    store = SupabaseStore()
    approval = make_approval("apr_reject")
    store.save_approval("run_test", approval)
    store.set_approval_status("run_test", approval.id, "rejected")

    status = await store.wait_for_approval(
        "run_test",
        approval.id,
        timeout_seconds=1,
        poll_seconds=0.01,
    )

    assert status == "rejected"
    assert store.claim_approval("run_test", approval.id) is False


@pytest.mark.asyncio
async def test_g4_timeout_skips_without_claim():
    store = SupabaseStore()
    approval = make_approval("apr_timeout")
    store.save_approval("run_test", approval)

    status = await store.wait_for_approval(
        "run_test",
        approval.id,
        timeout_seconds=0.05,
        poll_seconds=0.01,
    )

    assert status == "skipped"
    assert approval.status == "pending"
    assert store.claim_approval("run_test", approval.id) is False


@pytest.mark.asyncio
async def test_g4_concurrent_claim_allows_only_one_worker():
    approval = make_approval("apr_concurrent")
    approval.status = "approved"
    approval.idempotency_key = approval.id

    class AtomicClient:
        def __init__(self) -> None:
            self.claimed = False

        def rpc(self, name: str, params: dict) -> "RpcResult":
            assert name == "claim_approval"

            class RpcResult:
                def execute(inner_self) -> "Response":
                    if self.claimed:
                        return Response([])
                    self.claimed = True
                    return Response([{"claim_approval": True}])

            class Response:
                def __init__(inner_self, data: list) -> None:
                    inner_self.data = data

            return RpcResult()

    client = AtomicClient()
    stores = [SupabaseStore(), SupabaseStore()]
    for store in stores:
        store.save_approval("run_test", approval)
        store._client = client

    async def claim(store: SupabaseStore, worker: str) -> bool:
        store.get_approval = lambda _run, _id: approval
        return store.claim_approval("run_test", approval.id, worker)

    results = await asyncio.gather(
        claim(stores[0], "worker_a"),
        claim(stores[1], "worker_b"),
    )

    assert sum(results) == 1


def test_g4_repeated_decisions_do_not_overwrite_rejection():
    store = SupabaseStore()
    approval = make_approval("apr_repeat")
    store.save_approval("run_test", approval)

    store.set_approval_status("run_test", approval.id, "rejected")
    store.set_approval_status("run_test", approval.id, "approved")

    assert approval.status == "rejected"


@pytest.mark.asyncio
async def test_g4_worker_failure_can_be_recovered_once():
    store = SupabaseStore()
    approval = make_approval("apr_failure")
    store.save_approval("run_test", approval)
    store.set_approval_status("run_test", approval.id, "approved")

    assert store.claim_approval("run_test", approval.id, "worker_a") is True
    assert store.mark_execution_started("run_test", approval.id, "worker_a") is True
    assert store.mark_execution_failed("run_test", approval.id, "worker_a", "temporary failure") is True
    assert approval.execution_status == "failed"
    assert store.claim_approval("run_test", approval.id, "worker_b") is True


@pytest.mark.asyncio
async def test_g4_execution_payload_matches_tools_server_contract(monkeypatch):
    captured = {}

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {"ok": True}

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs) -> None:
            return None

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return None

        async def post(self, url, headers, json):
            captured["url"] = url
            captured["headers"] = headers
            captured["json"] = json
            return FakeResponse()

    monkeypatch.setattr("mcp_client.httpx.AsyncClient", FakeAsyncClient)
    client = MCPToolsClient(base_url="https://tools.example", secret="secret")

    await client.risky_request(
        method="POST",
        url="https://triplite-pehredaar.vercel.app/api/refunds",
        body={"booking_id": 41, "amount": 500},
        run_id="run_test",
        approval_id="apr_test",
        idempotency_key="apr_test",
    )

    assert captured["json"]["approved"] is True
    assert captured["json"]["run_id"] == "run_test"
    assert "approval_id" not in captured["json"]
    assert captured["headers"]["X-Idempotency-Key"] == "apr_test"

    await client.file_ticket_high(
        title="Refund exceeds booking total",
        finding_id="fnd_test",
        summary="Approved evidence",
        run_id="run_test",
        approval_id="apr_ticket",
        idempotency_key="apr_ticket",
    )

    assert captured["json"]["approved"] is True
    assert captured["json"]["run_id"] == "run_test"
    assert "approval_id" not in captured["json"]
    assert captured["headers"]["X-Idempotency-Key"] == "apr_ticket"
