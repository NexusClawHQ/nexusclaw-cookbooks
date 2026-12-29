"""Native Qwen-Agent & AgentScope governance middleware (zero external dependencies).

Supports Qwen-Agent ``BaseTool.call(params: str | dict)`` and AgentScope tool-dict
invocations with deterministic pre-call validation and post-call PII redaction /
3D Archive persistence.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from ..archive import StructuredArchiveGateway
from ..hitl import HitlWriteGate
from ..pii import PreModelPiiGateway
from ..rbac_sql import FiveLayerRbacSqlGateway


class QwenAgentGovernanceMiddleware:
    """Pre-call and post-call governance interceptor for Qwen-Agent and AgentScope tools."""

    def __init__(
        self,
        *,
        pii_gateway: PreModelPiiGateway | None = None,
        sql_gateway: FiveLayerRbacSqlGateway | None = None,
        hitl_gate: HitlWriteGate | None = None,
        archive_gateway: StructuredArchiveGateway | None = None,
        sql_tool_names: set[str] | None = None,
        readonly_tool_names: set[str] | None = None,
    ) -> None:
        self.pii = pii_gateway if pii_gateway is not None else PreModelPiiGateway()
        self.sql = sql_gateway if sql_gateway is not None else FiveLayerRbacSqlGateway()
        self.hitl = hitl_gate if hitl_gate is not None else HitlWriteGate()
        self.archive = archive_gateway if archive_gateway is not None else StructuredArchiveGateway()
        self.sql_tool_names = set(sql_tool_names or {"query_dw_sql", "execute_sql", "maxcompute_sql"})
        self.readonly_tool_names = set(readonly_tool_names or {"search_kb", "lookup_catalog", "chat_summary"})

    @staticmethod
    def _normalize_params(params: str | dict[str, Any]) -> dict[str, Any]:
        if isinstance(params, dict):
            return dict(params)
        if isinstance(params, str):
            stripped = params.strip()
            if not stripped:
                return {}
            try:
                parsed = json.loads(stripped)
                return parsed if isinstance(parsed, dict) else {"value": parsed}
            except json.JSONDecodeError:
                return {"text": params}
        return {"value": params}

    def pre_call(
        self,
        tool_name: str,
        params: str | dict[str, Any],
        *,
        principal: dict[str, Any],
        approval: Any = None,
        idempotency_key: str | None = None,
        current_etags: dict[str, str] | None = None,
        dialect: str | None = None,
        redact_input_pii: bool = True,
    ) -> dict[str, Any]:
        """Validate and sanitize tool parameters before invoking a Qwen-Agent/AgentScope tool."""
        parsed = self._normalize_params(params)
        session_id: str | None = None
        sanitized = dict(parsed)

        if redact_input_pii and tool_name not in self.sql_tool_names:
            for k, v in list(sanitized.items()):
                if isinstance(v, str):
                    red = self.pii.redact(v, session_id=session_id)
                    session_id = red.session_id
                    sanitized[k] = red.redacted_text

        if tool_name in self.sql_tool_names:
            sql_text = str(sanitized.get("sql") or "")
            if dialect:
                rw = self.sql.rewrite_scoped_query(
                    sql_text, principal, dialect=dialect, params=sanitized.get("params")
                )
                if rw.allowed:
                    sanitized["rewritten_sql"] = rw.rewritten_sql
                    sanitized["bound_params"] = rw.bound_params
                return {
                    "allowed": rw.allowed,
                    "gate": "sql",
                    "decision": rw.evaluation.decision,
                    "reasons": rw.evaluation.reasons,
                    "layer_triggered": rw.evaluation.layer_triggered,
                    "sanitized_params": sanitized,
                    "session_id": session_id,
                }
            ev = self.sql.evaluate(sql_text, principal, params=sanitized.get("params"))
            return {
                "allowed": ev.allowed,
                "gate": "sql",
                "decision": ev.decision,
                "reasons": ev.reasons,
                "layer_triggered": ev.layer_triggered,
                "sanitized_params": sanitized,
                "session_id": session_id,
            }

        if tool_name in self.readonly_tool_names:
            return {
                "allowed": True,
                "gate": "pii_only",
                "decision": "ALLOW",
                "reasons": [],
                "sanitized_params": sanitized,
                "session_id": session_id,
            }

        # State-mutating tools go through HITL Write Gate fail-closed
        res = self.hitl.execute_write(
            tool_name,
            sanitized,
            principal,
            approval=approval,
            idempotency_key=idempotency_key,
            current_etags=current_etags,
        )
        return {
            "allowed": res.allowed,
            "gate": "hitl",
            "decision": res.decision,
            "risk_tier": res.risk_tier,
            "reasons": res.reasons,
            "params_hash": res.params_hash,
            "execution_id": res.execution_id,
            "audit_entry_hash": res.audit_entry_hash,
            "sanitized_params": sanitized,
            "session_id": session_id,
        }

    def post_call(
        self,
        tool_name: str,
        raw_output: str | dict[str, Any],
        *,
        principal: dict[str, Any],
        session_id: str | None = None,
        restore_for_role: bool = False,
        archive_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Redact PII in tool outputs, optionally restore scoped tokens, and archive 3D record."""
        output_text = (
            raw_output if isinstance(raw_output, str) else json.dumps(raw_output, ensure_ascii=False)
        )
        red = self.pii.redact(output_text, session_id=session_id)
        final_output = red.redacted_text
        if restore_for_role:
            final_output = self.pii.restore(
                final_output,
                session_id=red.session_id,
                role=str(principal.get("role") or "frontline_agent"),
            )

        archive_record_id: str | None = None
        if archive_context is not None:
            rec = self.archive.record(
                org_id=str(archive_context.get("org_id") or principal.get("org_id") or ""),
                store_or_region_id=str(
                    archive_context.get("store_or_region_id")
                    or principal.get("store_id")
                    or principal.get("region_id")
                    or ""
                ),
                customer_id=str(archive_context["customer_id"]),
                actor_role=str(principal.get("role") or ""),
                stage=str(archive_context.get("stage") or "after_sales"),
                payload={"tool_name": tool_name, "governed_output": red.redacted_text},
                principal=principal,
            )
            archive_record_id = rec.record_id

        return {
            "tool_name": tool_name,
            "output": final_output,
            "session_id": red.session_id,
            "entities_redacted": red.entities_detected,
            "pii_receipt_sha256": red.receipt_sha256,
            "archive_record_id": archive_record_id,
        }

    def wrap_tool(
        self,
        tool_obj: Any,
        *,
        principal_provider: Callable[[], dict[str, Any]],
        dialect: str | None = None,
    ) -> Any:
        """Wrap any Qwen-Agent BaseTool (with .name and .call(params)) with governance."""
        middleware = self

        class _GovernedQwenTool:
            name = getattr(tool_obj, "name", tool_obj.__class__.__name__)
            description = getattr(tool_obj, "description", "")

            def call(
                self,
                params: str | dict[str, Any],
                *,
                approval: Any = None,
                archive_context: dict[str, Any] | None = None,
                **kwargs: Any,
            ) -> str:
                principal = principal_provider()
                pre = middleware.pre_call(
                    self.name,
                    params,
                    principal=principal,
                    approval=approval,
                    dialect=dialect,
                )
                if not pre["allowed"]:
                    return json.dumps(
                        {
                            "status": "BLOCKED",
                            "decision": pre["decision"],
                            "reasons": pre["reasons"],
                        },
                        ensure_ascii=False,
                    )
                raw = tool_obj.call(pre["sanitized_params"], **kwargs)
                post = middleware.post_call(
                    self.name,
                    raw,
                    principal=principal,
                    session_id=pre["session_id"],
                    archive_context=archive_context,
                )
                return str(post["output"])

        return _GovernedQwenTool()
