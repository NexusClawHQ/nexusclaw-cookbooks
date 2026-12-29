"""Zero-dependency pure Python WSGI & direct-dispatch HTTP Custom Tool for Dify.

Endpoints:
  - GET  /health
  - GET  /openapi.json
  - POST /pii/redact
  - POST /sql/validate
  - POST /hitl/propose
  - POST /archive/record

Designed for direct import into Dify Custom Tools using ``dify_openapi_3_1.json`` or
embedded deployment under any WSGI server (Gunicorn, uWSGI, wsgiref.simple_server).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Iterable

from .._crypto import constant_time_equals
from ..archive import StructuredArchiveGateway
from ..hitl import HitlWriteGate
from ..pii import PreModelPiiGateway
from ..rbac_sql import FiveLayerRbacSqlGateway

_STATUS_TEXT: dict[int, str] = {
    200: "200 OK",
    400: "400 Bad Request",
    401: "401 Unauthorized",
    403: "403 Forbidden",
    404: "404 Not Found",
    405: "405 Method Not Allowed",
    500: "500 Internal Server Error",
}


def load_dify_openapi_schema() -> dict[str, Any]:
    """Load the bundled OpenAPI 3.1.0 schema JSON for Dify Custom Tool import."""
    schema_path = Path(__file__).with_name("dify_openapi_3_1.json")
    return json.loads(schema_path.read_text(encoding="utf-8"))


class DifyGovernanceApp:
    """Zero-dependency pure Python WSGI application and direct dispatcher for Dify."""

    def __init__(
        self,
        *,
        pii_gateway: PreModelPiiGateway | None = None,
        sql_gateway: FiveLayerRbacSqlGateway | None = None,
        hitl_gate: HitlWriteGate | None = None,
        archive_gateway: StructuredArchiveGateway | None = None,
        api_key: str | None = None,
    ) -> None:
        self.pii = pii_gateway if pii_gateway is not None else PreModelPiiGateway()
        self.sql = sql_gateway if sql_gateway is not None else FiveLayerRbacSqlGateway()
        self.hitl = hitl_gate if hitl_gate is not None else HitlWriteGate()
        self.archive = archive_gateway if archive_gateway is not None else StructuredArchiveGateway()
        self.api_key = api_key

    def _check_auth(self, headers: dict[str, str] | None) -> bool:
        if not self.api_key:
            return True
        if not headers:
            return False
        norm_headers = {k.lower(): v for k, v in headers.items()}
        provided = norm_headers.get("x-nexusclaw-api-key")
        if not provided:
            auth = norm_headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                provided = auth[7:].strip()
        if not provided:
            return False
        return constant_time_equals(provided, self.api_key)

    def dispatch(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """In-process deterministic request dispatcher returning (status_code, json_dict)."""
        m = method.upper().strip()
        p = path.rstrip("/") or "/"

        if p == "/health" and m == "GET":
            return 200, {"status": "ok", "service": "nexusclaw-guard-dify-tool"}

        if p == "/openapi.json" and m == "GET":
            return 200, load_dify_openapi_schema()

        if not self._check_auth(headers):
            return 401, {"error": "UNAUTHORIZED", "message": "Missing or invalid API key"}

        payload = body if isinstance(body, dict) else {}

        if p == "/pii/redact":
            if m != "POST":
                return 405, {"error": "METHOD_NOT_ALLOWED"}
            text = payload.get("text")
            if not isinstance(text, str):
                return 400, {"error": "INVALID_REQUEST", "message": "Field 'text' (string) is required"}
            res = self.pii.redact(text, session_id=payload.get("session_id"))
            out = res.to_dict()
            restore_role = payload.get("restore_preview_role")
            if isinstance(restore_role, str) and restore_role:
                out["restored_preview"] = self.pii.restore(
                    res.redacted_text, session_id=res.session_id, role=restore_role
                )
            return 200, out

        if p == "/sql/validate":
            if m != "POST":
                return 405, {"error": "METHOD_NOT_ALLOWED"}
            sql = payload.get("sql")
            principal = payload.get("principal")
            if not isinstance(sql, str) or not isinstance(principal, dict):
                return 400, {
                    "error": "INVALID_REQUEST",
                    "message": "Fields 'sql' (string) and 'principal' (object) are required",
                }
            dialect = payload.get("dialect")
            if isinstance(dialect, str) and dialect:
                try:
                    rw = self.sql.rewrite_scoped_query(
                        sql,
                        principal,
                        dialect=dialect,
                        action=str(payload.get("action") or "SELECT"),
                        params=payload.get("params"),
                    )
                except ValueError as exc:
                    return 400, {"error": "INVALID_DIALECT", "message": str(exc)}
                return (200 if rw.allowed else 403), rw.to_dict()

            ev = self.sql.evaluate(
                sql,
                principal,
                action=str(payload.get("action") or "SELECT"),
                params=payload.get("params"),
            )
            return (200 if ev.allowed else 403), ev.to_dict()

        if p == "/hitl/propose":
            if m != "POST":
                return 405, {"error": "METHOD_NOT_ALLOWED"}
            tool_name = payload.get("tool_name")
            params = payload.get("params")
            principal = payload.get("principal")
            if not isinstance(tool_name, str) or not isinstance(params, dict) or not isinstance(principal, dict):
                return 400, {
                    "error": "INVALID_REQUEST",
                    "message": "Fields 'tool_name', 'params', and 'principal' are required",
                }
            ticket = self.hitl.propose_write(
                tool_name,
                params,
                principal,
                pinned_etags=payload.get("pinned_etags"),
            )
            tier, reasons = self.hitl.evaluate_risk(tool_name, params, principal)
            response: dict[str, Any] = {
                "ticket": ticket.to_dict(),
                "risk_tier": tier,
                "reasons": reasons,
                "requires_human_approval": tier == "L3_HITL_REQUIRED",
                "hard_denied": tier == "L4_HARD_DENY",
            }
            if payload.get("execute_if_allowed") and tier in ("L1_AUTO_ALLOW", "L2_SOFT_AUDIT"):
                exec_res = self.hitl.execute_write(
                    tool_name,
                    params,
                    principal,
                    idempotency_key=payload.get("idempotency_key"),
                )
                response["execution"] = exec_res.to_dict()
            return (403 if tier == "L4_HARD_DENY" else 200), response

        if p == "/archive/record":
            if m != "POST":
                return 405, {"error": "METHOD_NOT_ALLOWED"}
            required = ("org_id", "store_or_region_id", "customer_id", "actor_role", "stage", "payload")
            missing = [k for k in required if k not in payload]
            if missing or not isinstance(payload.get("payload"), dict):
                return 400, {
                    "error": "INVALID_REQUEST",
                    "message": f"Missing or invalid fields: {missing}",
                }
            principal = payload.get("principal")
            try:
                rec = self.archive.record(
                    org_id=str(payload["org_id"]),
                    store_or_region_id=str(payload["store_or_region_id"]),
                    customer_id=str(payload["customer_id"]),
                    actor_role=str(payload["actor_role"]),
                    stage=str(payload["stage"]),
                    payload=payload["payload"],
                    parent_record_id=payload.get("parent_record_id"),
                    principal=principal if isinstance(principal, dict) else None,
                )
            except PermissionError as exc:
                return 403, {"error": "ARCHIVE_ISOLATION_DENIED", "message": str(exc)}
            return 200, {
                "recorded": True,
                "record": rec.to_dict(),
                "chain_head_hash": self.archive.audit_ledger.head_hash,
            }

        return 404, {"error": "NOT_FOUND", "path": p}

    def __call__(
        self,
        environ: dict[str, Any],
        start_response: Callable[[str, list[tuple[str, str]]], Any],
    ) -> Iterable[bytes]:
        """Standard PEP 3333 WSGI entry point."""
        method = str(environ.get("REQUEST_METHOD", "GET"))
        path = str(environ.get("PATH_INFO", "/"))
        headers: dict[str, str] = {}
        for k, v in environ.items():
            if k.startswith("HTTP_"):
                header_name = k[5:].replace("_", "-").lower()
                headers[header_name] = str(v)

        body_dict: dict[str, Any] | None = None
        if method.upper() in ("POST", "PUT", "PATCH"):
            try:
                content_length = int(environ.get("CONTENT_LENGTH") or 0)
            except ValueError:
                content_length = 0
            stream = environ.get("wsgi.input")
            raw_bytes = stream.read(content_length) if stream is not None and content_length > 0 else b""
            if raw_bytes:
                try:
                    body_dict = json.loads(raw_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    err_bytes = json.dumps({"error": "INVALID_JSON"}).encode("utf-8")
                    start_response(
                        _STATUS_TEXT[400],
                        [
                            ("Content-Type", "application/json; charset=utf-8"),
                            ("Content-Length", str(len(err_bytes))),
                        ],
                    )
                    return [err_bytes]

        status_code, resp_obj = self.dispatch(method, path, body_dict, headers=headers)
        resp_bytes = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
        start_response(
            _STATUS_TEXT.get(status_code, f"{status_code} Status"),
            [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(resp_bytes))),
            ],
        )
        return [resp_bytes]
