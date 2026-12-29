"""Native CrewAI tool decorator and task archive callback adapter (zero dependencies).

Provides:
- ``guard_crew_tool`` decorator for CrewAI tool functions (PII, SQL firewall, HITL gate)
- ``archive_task_output`` task completion callback hooking CrewAI outputs into 3D Archive
"""

from __future__ import annotations

import functools
from typing import Any, Callable

from ..archive import ArchiveRecord, StructuredArchiveGateway
from ..hitl import HitlWriteGate
from ..pii import PreModelPiiGateway
from ..rbac_sql import FiveLayerRbacSqlGateway


class CrewAIGuardDecorator:
    """Governance decorator & task-output archive manager for CrewAI agents."""

    def __init__(
        self,
        *,
        pii_gateway: PreModelPiiGateway | None = None,
        sql_gateway: FiveLayerRbacSqlGateway | None = None,
        hitl_gate: HitlWriteGate | None = None,
        archive_gateway: StructuredArchiveGateway | None = None,
    ) -> None:
        self.pii = pii_gateway if pii_gateway is not None else PreModelPiiGateway()
        self.sql = sql_gateway if sql_gateway is not None else FiveLayerRbacSqlGateway()
        self.hitl = hitl_gate if hitl_gate is not None else HitlWriteGate()
        self.archive = archive_gateway if archive_gateway is not None else StructuredArchiveGateway()

    def guard_crew_tool(
        self,
        tool_name: str,
        *,
        mode: str = "hitl",
        redact_inputs: bool = True,
        redact_outputs: bool = True,
        raise_on_block: bool = False,
    ) -> Callable[[Callable[..., Any]], Callable[..., dict[str, Any]]]:
        """Decorate a CrewAI tool function with deterministic NexusClaw enforcement.

        Supported modes:
          - ``"pii"``: redacts string arguments before invocation and output after invocation.
          - ``"sql"``: validates ``sql`` against FiveLayerRbacSqlGateway fail-closed.
          - ``"hitl"``: validates write parameters & approval ticket against HitlWriteGate.
        """
        if mode not in ("pii", "sql", "hitl"):
            raise ValueError(f"Unsupported guard_crew_tool mode: {mode!r}")

        def _decorator(fn: Callable[..., Any]) -> Callable[..., dict[str, Any]]:
            @functools.wraps(fn)
            def _wrapped(
                *args: Any,
                principal: dict[str, Any] | None = None,
                approval: Any = None,
                idempotency_key: str | None = None,
                current_etags: dict[str, str] | None = None,
                **kwargs: Any,
            ) -> dict[str, Any]:
                caller = dict(principal or {})
                session_id: str | None = None

                # Optional input PII redaction on string kwargs
                safe_kwargs = dict(kwargs)
                if redact_inputs:
                    for k, v in list(safe_kwargs.items()):
                        if isinstance(v, str) and k != "sql":
                            red = self.pii.redact(v, session_id=session_id)
                            session_id = red.session_id
                            safe_kwargs[k] = red.redacted_text

                if mode == "sql":
                    sql_query = str(safe_kwargs.get("sql") or (args[0] if args else ""))
                    ev = self.sql.evaluate(sql_query, caller)
                    if not ev.allowed:
                        blocked = {
                            "allowed": False,
                            "decision": ev.decision,
                            "tool_name": tool_name,
                            "layer_triggered": ev.layer_triggered,
                            "reasons": ev.reasons,
                        }
                        if raise_on_block:
                            raise PermissionError(f"SQL blocked by {ev.layer_triggered}: {ev.reasons}")
                        return blocked

                elif mode == "hitl":
                    exec_res = self.hitl.execute_write(
                        tool_name,
                        safe_kwargs,
                        caller,
                        approval=approval,
                        idempotency_key=idempotency_key,
                        current_etags=current_etags,
                        executor=lambda _t, p: {"result": fn(*args, **p)},
                    )
                    if not exec_res.allowed:
                        blocked = {
                            "allowed": False,
                            "decision": exec_res.decision,
                            "tool_name": tool_name,
                            "risk_tier": exec_res.risk_tier,
                            "reasons": exec_res.reasons,
                            "params_hash": exec_res.params_hash,
                        }
                        if raise_on_block:
                            raise PermissionError(f"HITL write blocked ({exec_res.decision}): {exec_res.reasons}")
                        return blocked

                    raw_out = exec_res.effect["result"] if exec_res.effect else None
                    if redact_outputs and isinstance(raw_out, str):
                        red_out = self.pii.redact(raw_out, session_id=session_id)
                        session_id = red_out.session_id
                        raw_out = red_out.redacted_text
                    return {
                        "allowed": True,
                        "decision": "ALLOW",
                        "tool_name": tool_name,
                        "execution_id": exec_res.execution_id,
                        "audit_entry_hash": exec_res.audit_entry_hash,
                        "session_id": session_id,
                        "output": raw_out,
                    }

                # Invoke wrapped function for "pii" or allowed "sql"
                raw_out = fn(*args, **safe_kwargs)
                if redact_outputs and isinstance(raw_out, str):
                    red_out = self.pii.redact(raw_out, session_id=session_id)
                    session_id = red_out.session_id
                    raw_out = red_out.redacted_text
                return {
                    "allowed": True,
                    "decision": "ALLOW",
                    "tool_name": tool_name,
                    "session_id": session_id,
                    "output": raw_out,
                }

            return _wrapped

        return _decorator

    def archive_task_output(
        self,
        task_output: Any,
        *,
        principal: dict[str, Any],
        customer_id: str,
        stage: str,
        store_or_region_id: str | None = None,
        parent_record_id: str | None = None,
        redact_pii: bool = True,
    ) -> ArchiveRecord:
        """CrewAI Task(callback=...) compatible hook archiving task output into 3D Archive."""
        if isinstance(task_output, dict):
            payload = dict(task_output)
        elif hasattr(task_output, "raw"):
            payload = {"raw": str(getattr(task_output, "raw"))}
        else:
            payload = {"raw": str(task_output)}

        if redact_pii:
            payload, pii_res = self.pii.redact_dict(payload)
            payload["_pii_receipt_sha256"] = pii_res.receipt_sha256

        org_id = str(principal.get("org_id") or "")
        scope_id = str(
            store_or_region_id
            or principal.get("store_or_region_id")
            or principal.get("store_id")
            or principal.get("region_id")
            or ""
        )
        return self.archive.record(
            org_id=org_id,
            store_or_region_id=scope_id,
            customer_id=customer_id,
            actor_role=str(principal.get("role") or ""),
            stage=stage,
            payload=payload,
            parent_record_id=parent_record_id,
            principal=principal,
        )
