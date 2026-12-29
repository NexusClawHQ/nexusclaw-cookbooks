"""Native AutoGen reply hook and tool-execution gate (zero external dependencies).

Compatible with AutoGen ``ConversableAgent.register_reply(trigger, reply_func)`` signature:
  ``reply_func(recipient, messages=None, sender=None, config=None) -> tuple[bool, Any]``
"""

from __future__ import annotations

import json
from typing import Any

from ..hitl import HitlWriteGate
from ..pii import PreModelPiiGateway
from ..rbac_sql import FiveLayerRbacSqlGateway


class AutoGenReplyHook:
    """AutoGen register_reply compatible PII redaction hook and tool-execution gate."""

    def __init__(
        self,
        *,
        pii_gateway: PreModelPiiGateway | None = None,
        sql_gateway: FiveLayerRbacSqlGateway | None = None,
        hitl_gate: HitlWriteGate | None = None,
        sql_tool_names: set[str] | None = None,
    ) -> None:
        self.pii = pii_gateway if pii_gateway is not None else PreModelPiiGateway()
        self.sql = sql_gateway if sql_gateway is not None else FiveLayerRbacSqlGateway()
        self.hitl = hitl_gate if hitl_gate is not None else HitlWriteGate()
        self.sql_tool_names = set(sql_tool_names or {"query_dw_sql", "execute_sql", "run_sql"})
        self.last_session_id: str | None = None
        self.audit_events: list[dict[str, Any]] = []

    def message_redaction_hook(
        self,
        recipient: Any,
        messages: list[dict[str, Any]] | None = None,
        sender: Any = None,
        config: dict[str, Any] | None = None,
    ) -> tuple[bool, Any]:
        """Redact PII in incoming AutoGen messages before LLM reply generation.

        Mutates ``messages[-1]["content"]`` to its redacted vault-tokenized form and
        returns ``(False, None)`` so downstream AutoGen reply functions continue with
        sanitized text. If ``config={"short_circuit_on_pii": True}`` is passed and PII
        was detected, returns ``(True, sanitized_content)``.
        """
        cfg = dict(config or {})
        if not messages:
            return False, None

        latest = messages[-1]
        content = latest.get("content") if isinstance(latest, dict) else None
        if not isinstance(content, str) or not content:
            return False, None

        session_id = cfg.get("session_id") or self.last_session_id
        res = self.pii.redact(content, session_id=session_id)
        self.last_session_id = res.session_id

        if res.entities_detected > 0:
            latest["content"] = res.redacted_text
            latest["_nexusclaw_pii_session_id"] = res.session_id
            latest["_nexusclaw_pii_receipt"] = res.receipt_sha256
            self.audit_events.append(
                {
                    "hook": "message_redaction_hook",
                    "recipient": getattr(recipient, "name", str(recipient)),
                    "sender": getattr(sender, "name", str(sender)),
                    "session_id": res.session_id,
                    "entities_redacted": res.entities_detected,
                }
            )
            if cfg.get("short_circuit_on_pii"):
                return True, res.redacted_text
        return False, None

    def tool_execution_gate(
        self,
        recipient: Any,
        messages: list[dict[str, Any]] | None = None,
        sender: Any = None,
        config: dict[str, Any] | None = None,
    ) -> tuple[bool, Any]:
        """Inspect pending AutoGen tool_calls/function_call and block unsafe executions.

        Returns ``(True, blocked_reply_dict)`` to short-circuit execution fail-closed when
        any tool call violates SQL RBAC or HITL/TOCTOU/ETag rules; returns ``(False, None)``
        when all tool calls pass governance checks.
        """
        cfg = dict(config or {})
        principal = dict(cfg.get("principal") or {})
        approvals_map = dict(cfg.get("approvals") or {})
        if not messages:
            return False, None

        latest = messages[-1]
        if not isinstance(latest, dict):
            return False, None

        tool_calls = self._extract_tool_calls(latest)
        if not tool_calls:
            return False, None

        blocked_reports: list[dict[str, Any]] = []
        for call in tool_calls:
            name = call["name"]
            args = call["args"]
            call_id = call.get("id") or name

            if name in self.sql_tool_names:
                ev = self.sql.evaluate(str(args.get("sql") or ""), principal, params=args.get("params"))
                if not ev.allowed:
                    blocked_reports.append(
                        {
                            "tool_call_id": call_id,
                            "tool_name": name,
                            "gate": "sql",
                            "decision": ev.decision,
                            "layer_triggered": ev.layer_triggered,
                            "reasons": ev.reasons,
                        }
                    )
            else:
                approval = approvals_map.get(call_id) or approvals_map.get(name) or cfg.get("approval")
                res = self.hitl.execute_write(
                    name,
                    args,
                    principal,
                    approval=approval,
                    current_etags=cfg.get("current_etags"),
                    external_ref_drift=cfg.get("external_ref_drift"),
                )
                if not res.allowed:
                    blocked_reports.append(
                        {
                            "tool_call_id": call_id,
                            "tool_name": name,
                            "gate": "hitl",
                            "decision": res.decision,
                            "risk_tier": res.risk_tier,
                            "reasons": res.reasons,
                            "params_hash": res.params_hash,
                        }
                    )

        if blocked_reports:
            self.audit_events.append(
                {
                    "hook": "tool_execution_gate",
                    "decision": "BLOCK",
                    "blocked_calls": blocked_reports,
                }
            )
            return True, {
                "role": "tool",
                "content": json.dumps(
                    {"status": "BLOCKED_BY_NEXUSCLAW_GUARD", "violations": blocked_reports},
                    ensure_ascii=False,
                ),
            }

        self.audit_events.append(
            {
                "hook": "tool_execution_gate",
                "decision": "ALLOW",
                "checked_calls": len(tool_calls),
            }
        )
        return False, None

    @staticmethod
    def _extract_tool_calls(message: dict[str, Any]) -> list[dict[str, Any]]:
        extracted: list[dict[str, Any]] = []
        if isinstance(message.get("tool_calls"), list):
            for tc in message["tool_calls"]:
                fn = tc.get("function") if isinstance(tc, dict) else None
                if isinstance(fn, dict):
                    raw_args = fn.get("arguments", {})
                    if isinstance(raw_args, str):
                        try:
                            args = json.loads(raw_args)
                        except json.JSONDecodeError:
                            args = {"raw": raw_args}
                    elif isinstance(raw_args, dict):
                        args = raw_args
                    else:
                        args = {}
                    extracted.append(
                        {
                            "id": tc.get("id") or fn.get("name"),
                            "name": str(fn.get("name") or ""),
                            "args": args,
                        }
                    )
        elif isinstance(message.get("function_call"), dict):
            fc = message["function_call"]
            raw_args = fc.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    args = json.loads(raw_args)
                except json.JSONDecodeError:
                    args = {"raw": raw_args}
            elif isinstance(raw_args, dict):
                args = raw_args
            else:
                args = {}
            extracted.append({"id": fc.get("name"), "name": str(fc.get("name") or ""), "args": args})
        return extracted
