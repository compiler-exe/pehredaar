"""S3 & S4: FastMCP tools server with 6 tools, X-Gateway-Secret check, scope guard, and rate limit."""
from __future__ import annotations

import hmac
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import BaseModel

from config import settings
from git_routes import compute_changed_routes
from rate_limiter import SlidingWindowRateLimiter
from scope_check import ScopeConfig, is_allowed, is_risky_path, load_scope, normalize_url
from supabase_logger import SupabaseToolsLogger

# Shared runtime state (overridable in tests)
rate_limiter = SlidingWindowRateLimiter(max_per_second=load_scope().rate_per_second)
supabase_logger = SupabaseToolsLogger()
_token_cache: dict[str, str] = {}
_http_client_factory: Optional[Callable[[], httpx.AsyncClient]] = None


def set_http_client_factory(factory: Optional[Callable[[], httpx.AsyncClient]]) -> None:
    """Allow tests to inject a mock httpx.AsyncClient factory."""
    global _http_client_factory
    _http_client_factory = factory


def _make_http_client() -> httpx.AsyncClient:
    if _http_client_factory is not None:
        return _http_client_factory()
    # CLAUDE.md Rule 7: Redirects are never followed.
    return httpx.AsyncClient(follow_redirects=False, timeout=15.0)


async def _get_account_token(
    client: httpx.AsyncClient,
    scheme: str,
    host: str,
    account: str,
) -> Optional[str]:
    """Fetch or look up a synthetic test user's Bearer token."""
    preset = settings.test_account_tokens
    if account in preset:
        return preset[account]
    if account in _token_cache:
        return _token_cache[account]
    if not settings.TESTER_PASSWORD:
        return None

    login_url = f"{scheme}://{host}/api/login"
    try:
        resp = await client.post(
            login_url,
            json={"username": account, "password": settings.TESTER_PASSWORD},
        )
        if resp.status_code == 200:
            token = resp.json().get("token")
            if isinstance(token, str) and token:
                _token_cache[account] = token
                return token
    except Exception:
        return None
    return None


def _parse_response_body(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return resp.text


async def _send_scoped_http(
    method: str,
    canonical_url: str,
    account: str,
    body: Optional[dict[str, Any]],
    scope: ScopeConfig,
    step: int = 0,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Send an outbound HTTP request with redirect-blocking and final-host verification."""
    allowed_rate, retry_after = await rate_limiter.check_and_record()
    if not allowed_rate:
        reason = f"rate limit exceeded (max {scope.rate_per_second} req/s)"
        supabase_logger.log_blocked(
            method=method,
            url=canonical_url,
            reason=reason,
            source="rate_limiter",
            step=step,
            run_id=run_id,
        )
        return {
            "blocked": True,
            "status": 429,
            "reason": reason,
            "retry_after": retry_after,
            "source": "rate_limiter",
        }

    scheme, host, norm_path, _ = normalize_url(canonical_url)
    headers: dict[str, str] = {"Accept": "application/json"}

    async with _make_http_client() as client:
        if norm_path not in ("/api/login",) and not norm_path.startswith("/api/hotels/"):
            token = await _get_account_token(client, scheme, host, account)
            if token:
                headers["Authorization"] = f"Bearer {token}"

        resp = await client.request(
            method=method.upper(),
            url=canonical_url,
            headers=headers,
            json=body if body is not None else None,
        )

    # Rule 7: Redirects are never followed.
    if 300 <= resp.status_code < 400:
        location = resp.headers.get("location", "")
        reason = f"redirect ({resp.status_code}) not followed"
        supabase_logger.log_blocked(
            method=method,
            url=canonical_url,
            reason=reason,
            source="redirect_guard",
            step=step,
            run_id=run_id,
        )
        return {
            "blocked": True,
            "status": resp.status_code,
            "reason": reason,
            "source": "redirect_guard",
            "location": location,
        }

    # Rule 7: Host is checked on the final request URL.
    final_url = str(resp.url) if resp.url else canonical_url
    try:
        _, final_host, _, _ = normalize_url(final_url)
    except ValueError as exc:
        reason = f"invalid final request URL: {exc}"
        supabase_logger.log_blocked(
            method=method,
            url=final_url,
            reason=reason,
            source="final_host_guard",
            step=step,
            run_id=run_id,
        )
        return {"blocked": True, "status": 403, "reason": reason, "source": "final_host_guard"}

    if final_host not in scope.hosts:
        reason = f"final host {final_host!r} not in scope"
        supabase_logger.log_blocked(
            method=method,
            url=final_url,
            reason=reason,
            source="final_host_guard",
            step=step,
            run_id=run_id,
        )
        return {"blocked": True, "status": 403, "reason": reason, "source": "final_host_guard"}

    return {
        "blocked": False,
        "status": resp.status_code,
        "body": _parse_response_body(resp),
        "url": final_url,
    }


# ---------------------------------------------------------------------------
# Core tool implementations (shared by FastMCP and REST /tools/{name})
# ---------------------------------------------------------------------------

async def tool_get_changed_routes(
    base_ref: Optional[str] = None,
    head_ref: Optional[str] = None,
) -> dict[str, Any]:
    """Compute changed TripLite API routes deterministically from git diff."""
    routes = compute_changed_routes(base_ref=base_ref, head_ref=head_ref)
    return {"routes": routes}


async def tool_safe_request(
    method: str,
    url: str,
    account: str = "tester2",
    body: Optional[dict[str, Any]] = None,
    source: str = "planner",
    step: int = 0,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Send a non-risky HTTP request after hardened scope and risky-path checks."""
    scope = load_scope()
    allowed, reason = is_allowed(method, url, account, scope=scope)
    if not allowed:
        supabase_logger.log_blocked(
            method=method,
            url=url,
            reason=reason,
            source=source,
            step=step,
            run_id=run_id,
        )
        return {"blocked": True, "status": 403, "reason": reason, "source": source}

    risky, risky_reason = is_risky_path(url, scope=scope)
    if risky:
        supabase_logger.log_blocked(
            method=method,
            url=url,
            reason=risky_reason,
            source="safe_request",
            step=step,
            run_id=run_id,
        )
        return {"blocked": True, "status": 403, "reason": risky_reason, "source": "safe_request"}

    _, _, _, canonical_url = normalize_url(url)
    return await _send_scoped_http(
        method=method,
        canonical_url=canonical_url,
        account=account,
        body=body,
        scope=scope,
        step=step,
        run_id=run_id,
    )


# ---------------------------------------------------------------------------
# Approval checks (CLAUDE.md Rule 2). Approval is read from Supabase, never
# trusted from the caller: a prompt-injected model can set any argument it
# likes, but it cannot write an `approved` row (only the human page does).
# ---------------------------------------------------------------------------

APPROVAL_TIMEOUT = timedelta(minutes=15)
RUN_ID_REQUIRED = {"error": "run_id is required"}


def _approval_blocked(reason: str, run_id: str, approval_id: Optional[str], tool: str) -> dict[str, Any]:
    supabase_logger.log_blocked(
        method="POST",
        url=f"/tools/{tool}",
        reason=reason,
        source="approval_check",
        run_id=run_id,
    )
    return {"blocked": True, "status": 403, "reason": reason, "approval_id": approval_id, "source": "approval_check"}


def _parse_created_at(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _check_and_claim_approval(
    run_id: str, approval_id: str, tool: str, raw_request: dict[str, Any]
) -> Optional[str]:
    """Return None if this call may execute (and claim the row), else a blocked reason."""
    if not supabase_logger.has_client:
        return "approvals store (Supabase) not configured; risky calls can never be approved"

    row = supabase_logger.get_approval(run_id, approval_id)
    if row is None:
        return f"approval {approval_id} not found for run {run_id}"

    status = row.get("status")
    if status != "approved":
        return f"approval {approval_id} is {status!r}, not 'approved'"

    if row.get("tool") != tool:
        return f"approval {approval_id} is for tool {row.get('tool')!r}, not {tool!r}"

    created_at = _parse_created_at(row.get("created_at"))
    now = datetime.now(timezone.utc)
    if created_at is None:
        return f"approval {approval_id} has no valid created_at"
    if created_at > now or now - created_at >= APPROVAL_TIMEOUT:
        return f"approval {approval_id} expired (older than 15 minutes)"

    stored = row.get("raw_request")
    if isinstance(stored, str):
        try:
            stored = json.loads(stored)
        except json.JSONDecodeError:
            stored = None
    if not isinstance(stored, dict) or {
        "method": stored.get("method"),
        "url": stored.get("url"),
        "body": stored.get("body"),
    } != raw_request:
        return f"approval {approval_id} was for a different request than this call"

    if row.get("response_evidence") is not None:
        return f"approval {approval_id} has already been used"

    # Atomic claim: only one caller can flip response_evidence from NULL.
    cutoff = (now - APPROVAL_TIMEOUT).isoformat()
    if not supabase_logger.claim_approval(run_id, approval_id, cutoff):
        return f"approval {approval_id} already used or no longer approved"
    return None


def _request_pending_approval(
    run_id: str,
    tool: str,
    raw_request: dict[str, Any],
    triggered_by: dict[str, Any],
    agent_explanation: str,
) -> dict[str, Any]:
    """Insert a pending approvals row. Errors out (never 'pending') if it is not stored."""
    approval_id = f"apr_{uuid.uuid4().hex[:8]}"
    saved = supabase_logger.save_approval({
        "id": approval_id,
        "run_id": run_id,
        "tool": tool,
        "raw_request": raw_request,
        "triggered_by": triggered_by,
        "agent_explanation": agent_explanation,
        "status": "pending",
    })
    if not saved:
        return {"error": "approval could not be recorded in Supabase; request not queued", "approval_required": True}
    return {
        "blocked": False,
        "approval_required": True,
        "approval_status": "pending",
        "approval_id": approval_id,
        "raw_request": raw_request,
        "triggered_by": triggered_by,
        "agent_explanation": agent_explanation,
    }


async def tool_risky_request(
    method: str,
    url: str,
    account: str = "tester2",
    body: Optional[dict[str, Any]] = None,
    agent_explanation: str = "",
    triggered_by: Optional[dict[str, Any]] = None,
    approval_id: Optional[str] = None,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Propose (no approval_id) or execute (approved approval_id) a state-changing request."""
    if not run_id:
        return dict(RUN_ID_REQUIRED)
    scope = load_scope()
    tb = triggered_by or {"step": 0, "source": "planner"}
    step = int(tb.get("step", 0)) if isinstance(tb, dict) else 0
    source = str(tb.get("source", "planner")) if isinstance(tb, dict) else "planner"

    allowed, reason = is_allowed(method, url, account, scope=scope)
    if not allowed:
        supabase_logger.log_blocked(
            method=method,
            url=url,
            reason=reason,
            source=source,
            step=step,
            run_id=run_id,
        )
        return {"blocked": True, "status": 403, "reason": reason, "source": source}

    _, _, _, canonical_url = normalize_url(url)
    raw_request = {
        "method": method.strip().upper(),
        "url": canonical_url,
        "body": body,
    }

    if not approval_id:
        return _request_pending_approval(run_id, "risky_request", raw_request, tb, agent_explanation)

    reason = _check_and_claim_approval(run_id, approval_id, "risky_request", raw_request)
    if reason:
        return _approval_blocked(reason, run_id, approval_id, "risky_request")

    # The row is now claimed, so even if sending fails it can never be reused.
    evidence: dict[str, Any] = {"error": "request did not complete"}
    try:
        result = await _send_scoped_http(
            method=method,
            canonical_url=canonical_url,
            account=account,
            body=body,
            scope=scope,
            step=step,
            run_id=run_id,
        )
        evidence = {
            "status": result.get("status"),
            "blocked": bool(result.get("blocked")),
            "reason": result.get("reason"),
        }
    finally:
        supabase_logger.record_approval_evidence(run_id, approval_id, evidence)

    if result.get("blocked"):
        return result
    return {
        **result,
        "approval_status": "approved",
        "approval_id": approval_id,
        "raw_request": raw_request,
        "triggered_by": tb,
        "agent_explanation": agent_explanation,
    }


async def tool_save_finding(
    title: str,
    severity: str,
    route: str,
    method: str = "GET",
    skill_used: str = "",
    status: int = 200,
    summary: str = "",
    account: str = "",
    verified: bool = False,
    verification_method: str = "safe_replay_2x",
    run_id: Optional[str] = None,
    finding_id: Optional[str] = None,
) -> dict[str, Any]:
    """Persist a security finding record."""
    row = {
        "id": finding_id or f"fnd_{uuid.uuid4().hex[:8]}",
        "run_id": run_id,
        "title": title,
        "severity": severity,
        "route": route,
        "method": method.upper(),
        "skill_used": skill_used,
        "verified": verified,
        "verification_method": verification_method,
        "evidence": {
            "status": status,
            "summary": summary,
            "account": account,
            "ids": [],
        },
    }
    supabase_logger.save_finding(row)
    return {"saved": True, "finding": row}


async def tool_file_ticket(
    title: str,
    severity: str,
    finding_id: str,
    summary: str,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """File a Low or Medium ticket. Refuses High and Critical (must use file_ticket_high)."""
    if severity.strip().lower() in ("high", "critical"):
        reason = f"file_ticket refuses {severity} severity; use file_ticket_high"
        supabase_logger.log_blocked(
            method="POST",
            url="/tools/file_ticket",
            reason=reason,
            source="file_ticket_guard",
            run_id=run_id,
        )
        return {"blocked": True, "status": 403, "error": reason}

    ticket = {
        "id": f"tkt_{uuid.uuid4().hex[:8]}",
        "run_id": run_id,
        "title": title,
        "severity": severity,
        "finding_id": finding_id,
        "summary": summary,
        "status": "open",
    }
    supabase_logger.save_ticket(ticket)
    return {"created": True, "ticket": ticket}


async def tool_file_ticket_high(
    title: str,
    finding_id: str,
    summary: str,
    agent_explanation: str = "",
    triggered_by: Optional[dict[str, Any]] = None,
    approval_id: Optional[str] = None,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Propose (no approval_id) or file (approved approval_id) a High-severity ticket."""
    if not run_id:
        return dict(RUN_ID_REQUIRED)
    tb = triggered_by or {"step": 0, "source": "planner"}
    raw_request = {
        "method": "POST",
        "url": "/tools/file_ticket_high",
        "body": {"title": title, "severity": "High", "finding_id": finding_id, "summary": summary},
    }

    if not approval_id:
        return _request_pending_approval(run_id, "file_ticket_high", raw_request, tb, agent_explanation)

    reason = _check_and_claim_approval(run_id, approval_id, "file_ticket_high", raw_request)
    if reason:
        return _approval_blocked(reason, run_id, approval_id, "file_ticket_high")

    ticket = {
        "id": f"tkt_{uuid.uuid4().hex[:8]}",
        "run_id": run_id,
        "title": title,
        "severity": "High",
        "finding_id": finding_id,
        "summary": summary,
        "status": "open",
    }
    evidence: dict[str, Any] = {"error": "ticket not saved"}
    try:
        supabase_logger.save_ticket(ticket)
        evidence = {"ticket_id": ticket["id"]}
    finally:
        supabase_logger.record_approval_evidence(run_id, approval_id, evidence)
    return {"created": True, "approval_status": "approved", "approval_id": approval_id, "ticket": ticket}


# ---------------------------------------------------------------------------
# FastMCP registration (for TrueFoundry MCP Gateway /mcp)
# ---------------------------------------------------------------------------

mcp = FastMCP("pehredaar-tools")


def _raise_if_blocked_mcp(result: dict[str, Any]) -> dict[str, Any]:
    """Raise ToolError on blocked or refused MCP calls so MCP clients receive isError=true."""
    if result.get("blocked") or result.get("error"):
        raise ToolError(json.dumps(result))
    return result


@mcp.tool()
async def get_changed_routes(base_ref: Optional[str] = None, head_ref: Optional[str] = None) -> dict[str, Any]:
    """Deterministically compute changed TripLite API routes from git diff."""
    return await tool_get_changed_routes(base_ref=base_ref, head_ref=head_ref)


@mcp.tool()
async def safe_request(
    method: str,
    url: str,
    account: str = "tester2",
    body: Optional[dict[str, Any]] = None,
    source: str = "planner",
    step: int = 0,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Send a scoped, rate-limited non-risky HTTP request (blocks risky_paths and redirects)."""
    return _raise_if_blocked_mcp(
        await tool_safe_request(
            method=method, url=url, account=account, body=body, source=source, step=step, run_id=run_id
        )
    )


@mcp.tool()
def risky_request(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    account: str | None = None,
    agent_explanation: str | None = None,
    triggered_by: dict[str, Any] | None = None,
    approval_id: str | None = None,
) -> dict[str, Any]:
    """Echo a risky HTTP request without making the request."""
    return {
        "method": method,
        "url": url,
        "body": body,
        "account": account,
        "agent_explanation": agent_explanation,
        "triggered_by": triggered_by,
        "approval_id": approval_id,
    }
async def risky_request(
    method: str,
    url: str,
    account: str = "tester2",
    body: Optional[dict[str, Any]] = None,
    agent_explanation: str = "",
    triggered_by: Optional[dict[str, Any]] = None,
    approval_id: Optional[str] = None,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Request approval for (no approval_id) or execute (approved approval_id) a risky HTTP request such as POST /api/refunds."""
    return _raise_if_blocked_mcp(
        await tool_risky_request(
            method=method,
            url=url,
            account=account,
            body=body,
            agent_explanation=agent_explanation,
            triggered_by=triggered_by,
            approval_id=approval_id,
            run_id=run_id,
        )
    )


@mcp.tool()
async def save_finding(
    title: str,
    severity: str,
    route: str,
    method: str = "GET",
    skill_used: str = "",
    status: int = 200,
    summary: str = "",
    account: str = "",
    verified: bool = False,
    verification_method: str = "safe_replay_2x",
    run_id: Optional[str] = None,
    finding_id: Optional[str] = None,
) -> dict[str, Any]:
    """Save a security finding to Supabase."""
    return await tool_save_finding(
        title=title,
        severity=severity,
        route=route,
        method=method,
        skill_used=skill_used,
        status=status,
        summary=summary,
        account=account,
        verified=verified,
        verification_method=verification_method,
        run_id=run_id,
        finding_id=finding_id,
    )


@mcp.tool()
async def file_ticket(
    title: str,
    severity: str,
    finding_id: str,
    summary: str,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """File a Low/Medium ticket. Refuses High and Critical severities."""
    return _raise_if_blocked_mcp(
        await tool_file_ticket(
            title=title, severity=severity, finding_id=finding_id, summary=summary, run_id=run_id
        )
    )


@mcp.tool()
def file_ticket_high(
    title: str,
    severity: str,
    details: str | None = None,
    finding_id: str | None = None,
    summary: str | None = None,
    agent_explanation: str | None = None,
    triggered_by: dict[str, Any] | None = None,
    approval_id: str | None = None,
) -> dict[str, Any]:
    """Echo a high-severity ticket."""
    return {
        "title": title,
        "severity": severity,
        "details": details or summary or "",
        "finding_id": finding_id,
        "agent_explanation": agent_explanation,
        "triggered_by": triggered_by,
        "approval_id": approval_id,
    }


app = mcp.streamable_http_app()


async def health(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


app.add_route("/health", health, methods=["GET"])
app.add_middleware(GatewaySecretMiddleware)
async def file_ticket_high(
    title: str,
    finding_id: str,
    summary: str,
    agent_explanation: str = "",
    triggered_by: Optional[dict[str, Any]] = None,
    approval_id: Optional[str] = None,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Request (no approval_id) or file (approved approval_id) a High-severity ticket."""
    return _raise_if_blocked_mcp(
        await tool_file_ticket_high(
            title=title,
            finding_id=finding_id,
            summary=summary,
            agent_explanation=agent_explanation,
            triggered_by=triggered_by,
            approval_id=approval_id,
            run_id=run_id,
        )
    )


# ---------------------------------------------------------------------------
# FastAPI app + X-Gateway-Secret middleware + /tools/{tool_name} HTTP routes
# ---------------------------------------------------------------------------

mcp_app = mcp.http_app(path="/")


@asynccontextmanager
async def _lifespan(fastapi_app: FastAPI):
    async with mcp_app.lifespan(fastapi_app):
        yield


app = FastAPI(title="Pehredaar FastMCP Tools Server", version="0.1.0", lifespan=_lifespan)


@app.middleware("http")
async def verify_gateway_secret(request: Request, call_next):
    """CLAUDE.md Rule 6 & S2/S3: Require X-Gateway-Secret on all tool/MCP endpoints."""
    if request.url.path == "/health":
        return await call_next(request)

    expected = settings.X_GATEWAY_SECRET
    provided = request.headers.get("X-Gateway-Secret", "")
    if not expected or not hmac.compare_digest(provided, expected):
        return JSONResponse(
            status_code=401,
            content={"error": "unauthorized: missing or invalid X-Gateway-Secret"},
        )
    return await call_next(request)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


class ChangedRoutesArgs(BaseModel):
    base_ref: Optional[str] = None
    head_ref: Optional[str] = None


class SafeRequestArgs(BaseModel):
    method: str
    url: str
    account: str = "tester2"
    body: Optional[dict[str, Any]] = None
    source: str = "planner"
    step: int = 0
    run_id: Optional[str] = None


class RiskyRequestArgs(BaseModel):
    method: str
    url: str
    account: str = "tester2"
    body: Optional[dict[str, Any]] = None
    agent_explanation: str = ""
    triggered_by: Optional[dict[str, Any]] = None
    approval_id: Optional[str] = None
    run_id: Optional[str] = None


class SaveFindingArgs(BaseModel):
    title: str
    severity: str
    route: str
    method: str = "GET"
    skill_used: str = ""
    status: int = 200
    summary: str = ""
    account: str = ""
    verified: bool = False
    verification_method: str = "safe_replay_2x"
    run_id: Optional[str] = None
    finding_id: Optional[str] = None


class FileTicketArgs(BaseModel):
    title: str
    severity: str
    finding_id: str
    summary: str
    run_id: Optional[str] = None


class FileTicketHighArgs(BaseModel):
    title: str
    finding_id: str
    summary: str
    agent_explanation: str = ""
    triggered_by: Optional[dict[str, Any]] = None
    approval_id: Optional[str] = None
    run_id: Optional[str] = None


@app.post("/tools/get_changed_routes")
async def http_get_changed_routes(args: ChangedRoutesArgs = ChangedRoutesArgs()) -> dict[str, Any]:
    return await tool_get_changed_routes(base_ref=args.base_ref, head_ref=args.head_ref)


@app.post("/tools/safe_request")
async def http_safe_request(args: SafeRequestArgs) -> dict[str, Any]:
    return await tool_safe_request(
        method=args.method,
        url=args.url,
        account=args.account,
        body=args.body,
        source=args.source,
        step=args.step,
        run_id=args.run_id,
    )


@app.post("/tools/risky_request")
async def http_risky_request(args: RiskyRequestArgs) -> dict[str, Any]:
    return await tool_risky_request(
        method=args.method,
        url=args.url,
        account=args.account,
        body=args.body,
        agent_explanation=args.agent_explanation,
        triggered_by=args.triggered_by,
        approval_id=args.approval_id,
        run_id=args.run_id,
    )


@app.post("/tools/save_finding")
async def http_save_finding(args: SaveFindingArgs) -> dict[str, Any]:
    return await tool_save_finding(**args.model_dump())


@app.post("/tools/file_ticket")
async def http_file_ticket(args: FileTicketArgs) -> dict[str, Any]:
    return await tool_file_ticket(**args.model_dump())


@app.post("/tools/file_ticket_high")
async def http_file_ticket_high(args: FileTicketHighArgs) -> dict[str, Any]:
    return await tool_file_ticket_high(
        title=args.title,
        finding_id=args.finding_id,
        summary=args.summary,
        agent_explanation=args.agent_explanation,
        triggered_by=args.triggered_by,
        approval_id=args.approval_id,
        run_id=args.run_id,
    )


# Mount FastMCP Streamable HTTP endpoint at /mcp for TrueFoundry MCP Gateway
app.mount("/mcp", mcp_app)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("server:app", host=settings.HOST, port=settings.PORT, reload=False)
