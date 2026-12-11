from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional
from supabase import Client, create_client
from config import settings
from models import ApprovalItem, RunReport


class SupabaseStore:
    """A3 (kill-switch status check) & A8 (write report JSON, approvals, tickets)."""

    def __init__(self) -> None:
        self._client: Optional[Client] = None
        if (
            settings.SUPABASE_URL
            and settings.SUPABASE_SERVICE_KEY
            and "your-project.supabase.co" not in settings.SUPABASE_URL
            and "your-supabase-" not in settings.SUPABASE_SERVICE_KEY
        ):
            self._client = create_client(settings.SUPABASE_URL, settings.SUPABASE_SERVICE_KEY)
        # In-memory fallback so A3 works locally even before C6 Supabase tables are live
        self._local_runs: dict[str, RunReport] = {}
        self._local_approvals: dict[tuple[str, str], ApprovalItem] = {}
        self._executed_approval_ids: set[tuple[str, str]] = set()

    def create_run(self, report: RunReport) -> None:
        self._local_runs[report.run_id] = report
        if self._client:
            self._client.table("runs").upsert({
                "id": report.run_id,
                "status": report.status,
                "target": report.target,
                "steps_used": report.steps_used,
                "report_json": report.model_dump(),
                "started_at": report.started_at,
            }).execute()

    def get_run_status(self, run_id: str) -> str:
        """A3: Check runs.status before every step."""
        if self._client:
            res = self._client.table("runs").select("status").eq("id", run_id).limit(1).execute()
            if res.data:
                return res.data[0]["status"]
        local = self._local_runs.get(run_id)
        return local.status if local else "running"

    def set_run_status(self, run_id: str, status: str) -> None:
        if run_id in self._local_runs:
            self._local_runs[run_id].status = status  # type: ignore[assignment]
        if self._client:
            self._client.table("runs").update({"status": status}).eq("id", run_id).execute()

    def save_approval(self, run_id: str, approval: ApprovalItem) -> None:
        """Create or upsert an approval request immediately so the report page can show it."""
        if approval.created_at is None:
            approval.created_at = datetime.now(timezone.utc).isoformat()
        self._local_approvals[(run_id, approval.id)] = approval
        if self._client:
            self._client.table("approvals").upsert({
                "id": approval.id,
                "run_id": run_id,
                "tool": approval.tool,
                "raw_request": approval.raw_request.model_dump(),
                "triggered_by": approval.triggered_by.model_dump(),
                "agent_explanation": approval.agent_explanation,
                "status": approval.status,
                "response_evidence": approval.response_evidence,
                "created_at": approval.created_at,
                "decided_at": approval.decided_at,
                "execution_status": approval.execution_status,
                "execution_claimed_at": approval.execution_claimed_at,
                "execution_started_at": approval.execution_started_at,
                "execution_finished_at": approval.execution_finished_at,
                "execution_worker_id": approval.execution_worker_id,
                "execution_attempt": approval.execution_attempt,
                "execution_error": approval.execution_error,
                "idempotency_key": approval.idempotency_key,
            }).execute()

    def get_approval(self, run_id: str, approval_id: str) -> Optional[ApprovalItem]:
        if self._client:
            res = (
                self._client.table("approvals")
                .select("id, tool, raw_request, triggered_by, agent_explanation, status, response_evidence, created_at, decided_at, execution_status, execution_claimed_at, execution_started_at, execution_finished_at, execution_worker_id, execution_attempt, execution_error, idempotency_key")
                .eq("run_id", run_id)
                .eq("id", approval_id)
                .limit(1)
                .execute()
            )
            if res.data:
                row = res.data[0]
                from models import RawRequestSpec, TriggeredBy
                approval = ApprovalItem(
                    id=row["id"],
                    tool=row["tool"],
                    raw_request=RawRequestSpec.model_validate(row["raw_request"]),
                    triggered_by=TriggeredBy.model_validate(row["triggered_by"]),
                    agent_explanation=row.get("agent_explanation", ""),
                    status=row["status"],
                    response_evidence=row.get("response_evidence"),
                    created_at=row.get("created_at"),
                    decided_at=row.get("decided_at"),
                    execution_status=row.get("execution_status", "not_started"),
                    execution_claimed_at=row.get("execution_claimed_at"),
                    execution_started_at=row.get("execution_started_at"),
                    execution_finished_at=row.get("execution_finished_at"),
                    execution_worker_id=row.get("execution_worker_id"),
                    execution_attempt=row.get("execution_attempt", 0),
                    execution_error=row.get("execution_error"),
                    idempotency_key=row.get("idempotency_key"),
                )
                self._local_approvals[(run_id, approval_id)] = approval
                return approval
        local = self._local_approvals.get((run_id, approval_id))
        if local:
            return local
        return None

    def set_approval_status(
        self,
        run_id: str,
        approval_id: str,
        status: str,
        response_evidence: Optional[dict] = None,
    ) -> None:
        if status not in ("pending", "approved", "rejected"):
            raise ValueError(f"Invalid approval status: {status}")
        key = (run_id, approval_id)
        local = self._local_approvals.get(key)
        if local:
            if status != "pending" and local.status != "pending" and local.status != status:
                return
            local.status = status  # type: ignore[assignment]
            if status != "pending":
                local.decided_at = datetime.now(timezone.utc).isoformat()
            if response_evidence is not None:
                local.response_evidence = response_evidence
        if self._client:
            if response_evidence is not None:
                self._client.table("approvals").update({
                    "response_evidence": response_evidence,
                }).eq("run_id", run_id).eq("id", approval_id).execute()
            if status != "pending":
                self._client.table("approvals").update({
                    "status": status,
                    "decided_at": datetime.now(timezone.utc).isoformat(),
                }).eq("run_id", run_id).eq("id", approval_id).eq("status", "pending").execute()

    def claim_approval(
        self,
        run_id: str,
        approval_id: str,
        worker_id: Optional[str] = None,
    ) -> bool:
        """Atomically claim an approved, unexpired approval using PostgreSQL."""
        worker_id = worker_id or f"worker_{uuid.uuid4().hex}"
        approval = self.get_approval(run_id, approval_id)
        if approval is None:
            return False
        if approval.idempotency_key is None:
            approval.idempotency_key = approval_id
            if self._client:
                self._client.table("approvals").update({
                    "idempotency_key": approval_id,
                }).eq("run_id", run_id).eq("id", approval_id).execute()

        if not self._client:
            if approval.status != "approved":
                return False
            if approval.execution_status in ("claimed", "running", "succeeded"):
                return False
            if approval.execution_status == "skipped":
                return False
            key = (run_id, approval_id)
            if key in self._executed_approval_ids:
                return False
            self._executed_approval_ids.add(key)
            approval.execution_status = "claimed"
            approval.execution_claimed_at = datetime.now(timezone.utc).isoformat()
            approval.execution_worker_id = worker_id
            approval.execution_attempt += 1
            return True

        response = self._client.rpc("claim_approval", {
            "p_run_id": run_id,
            "p_approval_id": approval_id,
            "p_worker_id": worker_id,
            "p_idempotency_key": approval.idempotency_key,
            "p_timeout_seconds": settings.APPROVAL_TIMEOUT_SECONDS,
        }).execute()
        claimed = bool(response.data)
        if claimed:
            refreshed = self.get_approval(run_id, approval_id)
            if refreshed:
                self._local_approvals[(run_id, approval_id)] = refreshed
        return claimed

    def mark_execution_started(self, run_id: str, approval_id: str, worker_id: str) -> bool:
        if not self._client:
            approval = self._local_approvals.get((run_id, approval_id))
            if approval and approval.execution_worker_id == worker_id:
                approval.execution_status = "running"
                approval.execution_started_at = datetime.now(timezone.utc).isoformat()
                return True
            return False
        response = self._client.rpc("start_approval_execution", {
            "p_run_id": run_id,
            "p_approval_id": approval_id,
            "p_worker_id": worker_id,
        }).execute()
        return bool(response.data)

    def mark_execution_succeeded(
        self,
        run_id: str,
        approval_id: str,
        worker_id: str,
        response_evidence: Optional[dict] = None,
    ) -> bool:
        if not self._client:
            approval = self._local_approvals.get((run_id, approval_id))
            if approval and approval.execution_worker_id == worker_id:
                approval.execution_status = "succeeded"
                approval.execution_finished_at = datetime.now(timezone.utc).isoformat()
                approval.response_evidence = response_evidence
                return True
            return False
        response = self._client.rpc("finish_approval_execution", {
            "p_run_id": run_id,
            "p_approval_id": approval_id,
            "p_worker_id": worker_id,
            "p_success": True,
            "p_error": None,
            "p_response_evidence": response_evidence,
        }).execute()
        return bool(response.data)

    def mark_execution_failed(
        self,
        run_id: str,
        approval_id: str,
        worker_id: str,
        error: str,
    ) -> bool:
        if not self._client:
            approval = self._local_approvals.get((run_id, approval_id))
            if approval and approval.execution_worker_id == worker_id:
                approval.execution_status = "failed"
                approval.execution_finished_at = datetime.now(timezone.utc).isoformat()
                approval.execution_error = error
                self._executed_approval_ids.discard((run_id, approval_id))
                return True
            return False
        response = self._client.rpc("finish_approval_execution", {
            "p_run_id": run_id,
            "p_approval_id": approval_id,
            "p_worker_id": worker_id,
            "p_success": False,
            "p_error": error,
            "p_response_evidence": None,
        }).execute()
        return bool(response.data)

    def skip_timed_out_approval(self, run_id: str, approval_id: str) -> bool:
        approval = self.get_approval(run_id, approval_id)
        if approval is not None:
            approval.execution_status = "skipped"
            approval.execution_finished_at = datetime.now(timezone.utc).isoformat()
        if not self._client:
            return approval is not None
        response = self._client.rpc("skip_timed_out_approval", {
            "p_run_id": run_id,
            "p_approval_id": approval_id,
            "p_timeout_seconds": settings.APPROVAL_TIMEOUT_SECONDS,
        }).execute()
        return bool(response.data)

    async def wait_for_approval(
        self,
        run_id: str,
        approval_id: str,
        timeout_seconds: Optional[float] = None,
        poll_seconds: Optional[float] = None,
    ) -> str:
        """Wait for approval/rejection or return 'skipped' after the 15-minute limit."""
        timeout = settings.APPROVAL_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
        poll = settings.APPROVAL_POLL_SECONDS if poll_seconds is None else poll_seconds
        deadline = time.monotonic() + timeout

        while True:
            if self.get_run_status(run_id) == "stopped":
                self.skip_timed_out_approval(run_id, approval_id)
                return "skipped"
            approval = self.get_approval(run_id, approval_id)
            if approval is None:
                return "skipped"
            if approval.created_at:
                try:
                    created = datetime.fromisoformat(approval.created_at.replace("Z", "+00:00"))
                    if datetime.now(timezone.utc) - created > timedelta(seconds=timeout):
                        self.skip_timed_out_approval(run_id, approval_id)
                        return "skipped"
                except (TypeError, ValueError):
                    pass
            if approval.status == "approved":
                return "approved"
            if approval.status == "rejected":
                return "rejected"
            if time.monotonic() >= deadline:
                return "skipped"
            await asyncio.sleep(max(poll, 0.05))

    def get_run_report(self, run_id: str) -> Optional[RunReport]:
        if run_id in self._local_runs:
            return self._local_runs[run_id]
        if self._client:
            res = self._client.table("runs").select("report_json").eq("id", run_id).limit(1).execute()
            if res.data and res.data[0].get("report_json"):
                return RunReport.model_validate(res.data[0]["report_json"])
        return None

    def save_full_report(self, report: RunReport) -> None:
        """A8: Persist report JSON, findings, approvals, and tickets to Supabase."""
        self._local_runs[report.run_id] = report
        if not self._client:
            return

        self._client.table("runs").upsert({
            "id": report.run_id,
            "status": report.status,
            "target": report.target,
            "steps_used": report.steps_used,
            "report_json": report.model_dump(),
            "started_at": report.started_at,
            "finished_at": report.finished_at,
        }).execute()

        if report.findings:
            self._client.table("findings").upsert([
                {"id": f.id, "run_id": report.run_id, **f.model_dump()}
                for f in report.findings
            ]).execute()

        if report.awaiting_approval:
            self._client.table("approvals").upsert([
                {
                    "id": a.id,
                    "run_id": report.run_id,
                    "tool": a.tool,
                    "raw_request": a.raw_request.model_dump(),
                    "triggered_by": a.triggered_by.model_dump(),
                    "agent_explanation": a.agent_explanation,
                    "status": a.status,
                    "response_evidence": a.response_evidence,
                    "created_at": a.created_at,
                    "decided_at": a.decided_at,
                    "idempotency_key": a.idempotency_key,
                }
                for a in report.awaiting_approval
            ]).execute()

        if report.tickets:
            self._client.table("tickets").upsert([
                {"id": t.id, "run_id": report.run_id, **t.model_dump()}
                for t in report.tickets
            ]).execute()

        if report.blocked:
            self._client.table("blocked").insert([
                {"run_id": report.run_id, **b.model_dump()}
                for b in report.blocked
            ]).execute()