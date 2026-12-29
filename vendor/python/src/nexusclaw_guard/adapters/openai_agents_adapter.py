"""Native OpenAI Agents SDK guardrail adapter (zero external dependencies).

Matches the OpenAI Agents SDK GuardrailFunctionOutput contract:
  GuardrailFunctionOutput(output_info=..., tripwire_triggered=bool)

Provides:
- ``input_guardrail``: Pre-model PII scanning & vault tokenization
- ``tool_guardrail``: Pre-tool SQL firewall & HITL/TOCTOU/ETag verification
- ``output_guardrail``: Post-model role-scoped restoration & leakage tripwire
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..hitl import HitlWriteGate
from ..pii import PreModelPiiGateway
from ..rbac_sql import FiveLayerRbacSqlGateway


@dataclass
class GuardrailFunctionOutput:
    """OpenAI Agents SDK compatible guardrail result shape."""

    output_info: dict[str, Any]
    tripwire_triggered: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "output_info": self.output_info,
            "tripwire_triggered": self.tripwire_triggered,
        }


class OpenAIAgentsGuardrail:
    """Drop-in input, tool-call, and output guardrails for OpenAI Agents SDK."""

    def __init__(
        self,
        *,
        pii_gateway: PreModelPiiGateway | None = None,
        sql_gateway: FiveLayerRbacSqlGateway | None = None,
        hitl_gate: HitlWriteGate | None = None,
        sql_tool_names: set[str] | None = None,
        tripwire_on_input_pii: bool = False,
    ) -> None:
        self.pii = pii_gateway if pii_gateway is not None else PreModelPiiGateway()
        self.sql = sql_gateway if sql_gateway is not None else FiveLayerRbacSqlGateway()
        self.hitl = hitl_gate if hitl_gate is not None else HitlWriteGate()
        self.sql_tool_names = set(sql_tool_names or {"query_dw_sql", "execute_sql", "run_sql"})
        self.tripwire_on_input_pii = tripwire_on_input_pii

    def input_guardrail(
        self,
        ctx: Any,
        agent: Any,
        input_data: str | list[dict[str, Any]],
        *,
        session_id: str | None = None,
    ) -> GuardrailFunctionOutput:
        """Scan and redact PII on user inputs before they enter the agent loop."""
        if isinstance(input_data, list):
            parts = [str(item.get("content", "")) if isinstance(item, dict) else str(item) for item in input_data]
            text = "\n".join(parts)
        else:
            text = str(input_data)

        red = self.pii.redact(text, session_id=session_id)
        triggered = self.tripwire_on_input_pii and red.entities_detected > 0
        return GuardrailFunctionOutput(
            output_info={
                "agent": getattr(agent, "name", str(agent)),
                "session_id": red.session_id,
                "redacted_text": red.redacted_text,
                "entities_detected": red.entities_detected,
                "receipt_sha256": red.receipt_sha256,
                "findings": [f.to_dict() for f in red.findings],
            },
            tripwire_triggered=triggered,
        )

    def tool_guardrail(
        self,
        ctx: Any,
        tool_name: str,
        tool_args: dict[str, Any],
        *,
        principal: dict[str, Any],
        approval: Any = None,
        idempotency_key: str | None = None,
        current_etags: dict[str, str] | None = None,
        external_ref_drift: dict[str, Any] | None = None,
    ) -> GuardrailFunctionOutput:
        """Enforce SQL 5-layer RBAC or HITL TOCTOU/ETag checks before executing a tool."""
        if tool_name in self.sql_tool_names:
            sql = str(tool_args.get("sql") or "")
            ev = self.sql.evaluate(sql, principal, params=tool_args.get("params"))
            return GuardrailFunctionOutput(
                output_info={
                    "gate": "sql",
                    "tool_name": tool_name,
                    "decision": ev.decision,
                    "layer_triggered": ev.layer_triggered,
                    "reasons": ev.reasons,
                    "layer_trace": ev.layer_trace,
                },
                tripwire_triggered=not ev.allowed,
            )

        res = self.hitl.execute_write(
            tool_name,
            tool_args,
            principal,
            approval=approval,
            idempotency_key=idempotency_key,
            current_etags=current_etags,
            external_ref_drift=external_ref_drift,
        )
        return GuardrailFunctionOutput(
            output_info={
                "gate": "hitl",
                "tool_name": tool_name,
                "decision": res.decision,
                "risk_tier": res.risk_tier,
                "reasons": res.reasons,
                "params_hash": res.params_hash,
                "execution_id": res.execution_id,
                "audit_entry_hash": res.audit_entry_hash,
            },
            tripwire_triggered=not res.allowed,
        )

    def output_guardrail(
        self,
        ctx: Any,
        agent: Any,
        agent_output: str,
        *,
        session_id: str | None = None,
        role: str = "frontline_agent",
    ) -> GuardrailFunctionOutput:
        """Restore authorized vault tokens per role and tripwire if raw unredacted PII leaked."""
        text = str(agent_output)
        # First detect if the model emitted any unredacted raw PII not from our vault
        leak_scan = self.pii.redact(text)
        leaked_raw = leak_scan.entities_detected > 0 and role != "admin_compliance"

        restored = (
            self.pii.restore(text, session_id=session_id, role=role)
            if session_id
            else leak_scan.redacted_text
        )
        return GuardrailFunctionOutput(
            output_info={
                "agent": getattr(agent, "name", str(agent)),
                "role": role,
                "session_id": session_id,
                "restored_output": restored,
                "unredacted_raw_leak_detected": leaked_raw,
                "leaked_entities_count": leak_scan.entities_detected if leaked_raw else 0,
            },
            tripwire_triggered=leaked_raw,
        )
