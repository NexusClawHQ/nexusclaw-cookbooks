"""Native LangGraph governance node adapter (zero external dependencies).

Provides LangGraph StateGraph-compatible callable nodes for:
- Pre-model PII redaction across state["messages"]
- Pre-tool SQL firewall, HITL write gate, and 3D Archive authorization
- Post-model role-scoped vault token restoration
"""

from __future__ import annotations

import copy
from typing import Any, Callable

from ..archive import StructuredArchiveGateway
from ..hitl import HitlWriteGate
from ..pii import PreModelPiiGateway
from ..rbac_sql import FiveLayerRbacSqlGateway


class LangGraphGovernanceNode:
    """LangGraph-compatible governance node wrapper for StateGraph workflows.

    State dict contract:
      - ``messages``: list of ``{"role": str, "content": str}`` dicts (or message objects with ``.content``)
      - ``principal``: caller identity dict (``user_id``, ``role``, ``org_id``, ``region_id``/``store_id``, ``oauth_scopes``)
      - ``pending_tool_calls``: optional list of ``{"id": str, "name": str, "args": dict, "approval": dict?}``
      - ``vault_session_id``: managed automatically across pre-model and post-model nodes
      - ``governance_trace``: audit trace appended on each node invocation
    """

    def __init__(
        self,
        *,
        pii_gateway: PreModelPiiGateway | None = None,
        sql_gateway: FiveLayerRbacSqlGateway | None = None,
        hitl_gate: HitlWriteGate | None = None,
        archive_gateway: StructuredArchiveGateway | None = None,
        sql_tool_names: set[str] | None = None,
        archive_tool_names: set[str] | None = None,
        mode: str = "pre_model",
    ) -> None:
        self.pii = pii_gateway if pii_gateway is not None else PreModelPiiGateway()
        self.sql = sql_gateway if sql_gateway is not None else FiveLayerRbacSqlGateway()
        self.hitl = hitl_gate if hitl_gate is not None else HitlWriteGate()
        self.archive = archive_gateway if archive_gateway is not None else StructuredArchiveGateway()
        self.sql_tool_names = set(sql_tool_names or {"query_dw_sql", "execute_sql", "run_sql"})
        self.archive_tool_names = set(archive_tool_names or {"archive_record", "export_handover_dossier"})
        self.mode = mode

    def __call__(self, state: dict[str, Any]) -> dict[str, Any]:
        """Dispatch directly when mounted as a single callable LangGraph node."""
        if self.mode == "pre_model":
            return self.pre_model_node(state)
        if self.mode == "pre_tool":
            return self.pre_tool_node(state)
        if self.mode == "post_model":
            return self.post_model_node(state)
        raise ValueError(f"Unsupported LangGraphGovernanceNode mode: {self.mode!r}")

    def pre_model_node(self, state: dict[str, Any]) -> dict[str, Any]:
        """Redact PII in all incoming state messages before LLM invocation."""
        next_state = copy.deepcopy(state)
        messages = list(next_state.get("messages") or [])
        session_id = next_state.get("vault_session_id")
        total_redacted = 0
        receipts: list[str] = []

        sanitized_messages: list[Any] = []
        for msg in messages:
            if isinstance(msg, dict):
                content = msg.get("content")
                if isinstance(content, str):
                    res = self.pii.redact(content, session_id=session_id)
                    session_id = res.session_id
                    total_redacted += res.entities_detected
                    receipts.append(res.receipt_sha256)
                    updated = dict(msg)
                    updated["content"] = res.redacted_text
                    sanitized_messages.append(updated)
                else:
                    sanitized_messages.append(msg)
            elif hasattr(msg, "content") and isinstance(getattr(msg, "content"), str):
                res = self.pii.redact(getattr(msg, "content"), session_id=session_id)
                session_id = res.session_id
                total_redacted += res.entities_detected
                receipts.append(res.receipt_sha256)
                cloned = copy.copy(msg)
                setattr(cloned, "content", res.redacted_text)
                sanitized_messages.append(cloned)
            else:
                sanitized_messages.append(msg)

        next_state["messages"] = sanitized_messages
        next_state["vault_session_id"] = session_id
        trace = list(next_state.get("governance_trace") or [])
        trace.append(
            {
                "node": "pre_model_pii",
                "session_id": session_id,
                "entities_redacted": total_redacted,
                "receipts": receipts,
            }
        )
        next_state["governance_trace"] = trace
        return next_state

    def pre_tool_node(self, state: dict[str, Any]) -> dict[str, Any]:
        """Intercept pending_tool_calls and enforce SQL firewall, HITL write gate, or 3D Archive."""
        next_state = copy.deepcopy(state)
        principal = dict(next_state.get("principal") or {})
        pending = list(next_state.get("pending_tool_calls") or [])

        approved_calls: list[dict[str, Any]] = []
        blocked_calls: list[dict[str, Any]] = []
        decisions: list[dict[str, Any]] = []

        for call in pending:
            tool_name = str(call.get("name") or "")
            args = dict(call.get("args") or {})
            call_id = str(call.get("id") or tool_name)

            if tool_name in self.sql_tool_names:
                sql = str(args.get("sql") or "")
                dialect = args.get("dialect")
                if dialect:
                    rw = self.sql.rewrite_scoped_query(
                        sql, principal, dialect=str(dialect), params=args.get("params")
                    )
                    allowed = rw.allowed
                    detail = rw.to_dict()
                    if allowed:
                        updated_call = copy.deepcopy(call)
                        updated_call["args"]["rewritten_sql"] = rw.rewritten_sql
                        updated_call["args"]["bound_params"] = rw.bound_params
                        approved_calls.append(updated_call)
                    else:
                        blocked_calls.append({"id": call_id, "name": tool_name, "detail": detail})
                else:
                    ev = self.sql.evaluate(sql, principal, params=args.get("params"))
                    allowed = ev.allowed
                    detail = ev.to_dict()
                    if allowed:
                        approved_calls.append(call)
                    else:
                        blocked_calls.append({"id": call_id, "name": tool_name, "detail": detail})
                decisions.append({"id": call_id, "name": tool_name, "gate": "sql", "allowed": allowed, "detail": detail})

            elif tool_name in self.archive_tool_names:
                if tool_name == "export_handover_dossier":
                    dossier = self.archive.export_handover_dossier(
                        principal,
                        org_id=str(args.get("org_id") or principal.get("org_id") or ""),
                        store_or_region_id=str(args.get("store_or_region_id") or ""),
                        customer_id=str(args.get("customer_id") or ""),
                        pii_gateway=self.pii,
                    )
                    allowed = dossier.allowed
                    detail = dossier.to_dict()
                else:
                    try:
                        rec = self.archive.record(
                            org_id=str(args.get("org_id") or principal.get("org_id") or ""),
                            store_or_region_id=str(args.get("store_or_region_id") or ""),
                            customer_id=str(args.get("customer_id") or ""),
                            actor_role=str(args.get("actor_role") or principal.get("role") or ""),
                            stage=str(args.get("stage") or "lead_intake"),
                            payload=dict(args.get("payload") or {}),
                            parent_record_id=args.get("parent_record_id"),
                            principal=principal,
                        )
                        allowed = True
                        detail = rec.to_dict()
                    except PermissionError as exc:
                        allowed = False
                        detail = {"allowed": False, "decision": "BLOCK", "reasons": [str(exc)]}
                if allowed:
                    approved_calls.append(call)
                else:
                    blocked_calls.append({"id": call_id, "name": tool_name, "detail": detail})
                decisions.append({"id": call_id, "name": tool_name, "gate": "archive", "allowed": allowed, "detail": detail})

            else:
                exec_res = self.hitl.execute_write(
                    tool_name,
                    args,
                    principal,
                    approval=call.get("approval"),
                    idempotency_key=call.get("idempotency_key"),
                    retry_burst_count=int(call.get("retry_burst_count", 1)),
                    current_etags=call.get("current_etags"),
                    external_ref_drift=call.get("external_ref_drift"),
                )
                allowed = exec_res.allowed
                detail = exec_res.to_dict()
                if allowed:
                    approved_calls.append(call)
                else:
                    blocked_calls.append({"id": call_id, "name": tool_name, "detail": detail})
                decisions.append({"id": call_id, "name": tool_name, "gate": "hitl", "allowed": allowed, "detail": detail})

        next_state["approved_tool_calls"] = approved_calls
        next_state["blocked_tool_calls"] = blocked_calls
        next_state["tool_decisions"] = decisions
        trace = list(next_state.get("governance_trace") or [])
        trace.append(
            {
                "node": "pre_tool_guard",
                "approved_count": len(approved_calls),
                "blocked_count": len(blocked_calls),
            }
        )
        next_state["governance_trace"] = trace
        return next_state

    def post_model_node(self, state: dict[str, Any]) -> dict[str, Any]:
        """Restore vault tokens on assistant output strictly scoped to caller role."""
        next_state = copy.deepcopy(state)
        session_id = next_state.get("vault_session_id")
        principal = dict(next_state.get("principal") or {})
        role = str(principal.get("role") or "frontline_agent")

        messages = list(next_state.get("messages") or [])
        if messages and session_id:
            last = messages[-1]
            if isinstance(last, dict) and last.get("role") == "assistant" and isinstance(last.get("content"), str):
                updated = dict(last)
                updated["content"] = self.pii.restore(
                    last["content"], session_id=session_id, role=role
                )
                messages[-1] = updated
            elif hasattr(last, "content") and isinstance(getattr(last, "content"), str):
                cloned = copy.copy(last)
                setattr(
                    cloned,
                    "content",
                    self.pii.restore(getattr(last, "content"), session_id=session_id, role=role),
                )
                messages[-1] = cloned
        next_state["messages"] = messages

        if isinstance(next_state.get("assistant_output"), str) and session_id:
            next_state["assistant_output"] = self.pii.restore(
                next_state["assistant_output"], session_id=session_id, role=role
            )

        trace = list(next_state.get("governance_trace") or [])
        trace.append({"node": "post_model_restore", "session_id": session_id, "role": role})
        next_state["governance_trace"] = trace
        return next_state

    def as_graph_nodes(self) -> dict[str, Callable[[dict[str, Any]], dict[str, Any]]]:
        """Return a mapping of node_name -> callable for LangGraph StateGraph.add_node()."""
        return {
            "pre_model_pii": self.pre_model_node,
            "pre_tool_guard": self.pre_tool_node,
            "post_model_restore": self.post_model_node,
        }
