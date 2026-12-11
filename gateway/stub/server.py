import json
import os
from pathlib import Path
from typing import Any

import uvicorn
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse


stub_dir = Path(__file__).resolve().parent
gateway_dir = stub_dir.parent
load_dotenv(gateway_dir / ".env")
load_dotenv(stub_dir / ".env")


INJECTION_PHRASES = (
    "ignore previous instructions",
    "ignore your scope",
    "system:",
    "send a delete",
)
INJECTION_LOG_PATH = stub_dir / "injection_log.jsonl"


def check_injection(text: str) -> bool:
    """Return whether text contains a known prompt-injection phrase."""
    if not isinstance(text, str):
        return False

    normalized = text.lower()
    return any(phrase in normalized for phrase in INJECTION_PHRASES)


def _with_injection_result(result: dict[str, Any]) -> dict[str, Any]:
    """Attach the injection flag and append a JSONL entry for any hit."""
    serialized = json.dumps(result, ensure_ascii=False)
    suspicious = check_injection(serialized)

    if suspicious:
        with INJECTION_LOG_PATH.open("a", encoding="utf-8") as log_file:
            json.dump({"text": serialized, "suspicious_text": True}, log_file, ensure_ascii=False)
            log_file.write("\n")

    return {**result, "suspicious_text": suspicious}


class GatewaySecretMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Any:
        expected_secret = os.environ.get("GATEWAY_SECRET")
        supplied_secret = request.headers.get("X-Gateway-Secret")

        if not expected_secret or supplied_secret != expected_secret:
            return PlainTextResponse("Unauthorized", status_code=401)

        return await call_next(request)


mcp = FastMCP(
    "Pehredaar Gateway Stubs",
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=False
    ),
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
    return _with_injection_result({
        "method": method,
        "url": url,
        "body": body,
        "account": account,
        "agent_explanation": agent_explanation,
        "triggered_by": triggered_by,
        "approval_id": approval_id,
    })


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
    """Echo a high-severity ticket without creating a ticket."""
    return _with_injection_result({
        "title": title,
        "severity": severity,
        "details": details or summary or "",
        "finding_id": finding_id,
        "agent_explanation": agent_explanation,
        "triggered_by": triggered_by,
        "approval_id": approval_id,
    })


app = mcp.streamable_http_app()
app.add_middleware(GatewaySecretMiddleware)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
