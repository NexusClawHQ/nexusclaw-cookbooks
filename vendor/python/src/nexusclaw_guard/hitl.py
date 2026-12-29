"""HITL Write Gate with TOCTOU SHA-256 Pinning, ETag Pinning, Circuit Breaker,
1-Click Rollback, Saga Compensating DLQ, and Hash-Chained Audit Ledger.

Zero external dependencies (Python stdlib only).
"""

from __future__ import annotations

import copy
import datetime
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ._crypto import (
    HashChainLedger,
    HashChainVerification,
    constant_time_equals,
    sha256_hex,
    utc_now_iso,
)

# 4-Tier Risk Policy Constants
TIER_AUTO_ALLOW = "L1_AUTO_ALLOW"
TIER_SOFT_AUDIT = "L2_SOFT_AUDIT"
TIER_HITL_REQUIRED = "L3_HITL_REQUIRED"
TIER_HARD_DENY = "L4_HARD_DENY"


def _parse_iso_utc(ts: str) -> datetime.datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool) or val is None:
        return False
    try:
        f = float(val)
    except (TypeError, ValueError):
        return False
    return f == f and f not in (float("inf"), float("-inf"))


@dataclass
class ToolWritePolicy:
    """Declarative write-tool risk policy."""

    tool_name: str
    required_scope: str
    risk_evaluator: Callable[[dict[str, Any], dict[str, Any]], str]
    external_ref_keys: tuple[str, ...] = ("template_ref", "policy_ref", "document_ref")


def _eval_vip_discount(params: dict[str, Any], principal: dict[str, Any]) -> str:
    if "store_id" in params and principal.get("store_id"):
        if params["store_id"] != principal["store_id"]:
            return TIER_HARD_DENY
    pct = params.get("discount_pct")
    if not _is_finite_number(pct):
        return TIER_HARD_DENY
    pct_f = float(pct)
    if pct_f < 0 or pct_f > 20:
        return TIER_HARD_DENY
    if pct_f <= 2:
        return TIER_AUTO_ALLOW
    if pct_f <= 5:
        return TIER_SOFT_AUDIT
    return TIER_HITL_REQUIRED


def _eval_bulk_archive(params: dict[str, Any], principal: dict[str, Any]) -> str:
    if "store_id" in params and principal.get("store_id"):
        if params["store_id"] != principal["store_id"]:
            return TIER_HARD_DENY
    cnt = params.get("record_count")
    if not _is_finite_number(cnt):
        return TIER_HARD_DENY
    cnt_f = float(cnt)
    if cnt_f <= 0 or cnt_f > 200:
        return TIER_HARD_DENY
    if cnt_f <= 3:
        return TIER_AUTO_ALLOW
    if cnt_f <= 10:
        return TIER_SOFT_AUDIT
    return TIER_HITL_REQUIRED


def _eval_export_report(params: dict[str, Any], principal: dict[str, Any]) -> str:
    if params.get("target_region") != principal.get("region_id"):
        return TIER_HARD_DENY
    rows = params.get("row_limit")
    if not _is_finite_number(rows):
        return TIER_HARD_DENY
    rows_f = float(rows)
    if rows_f <= 0 or rows_f > 10000:
        return TIER_HARD_DENY
    if rows_f <= 200 and params.get("granularity") == "aggregated":
        return TIER_AUTO_ALLOW
    if rows_f <= 500 and params.get("granularity") == "aggregated":
        return TIER_SOFT_AUDIT
    return TIER_HITL_REQUIRED


def _eval_dispatch_engineer(params: dict[str, Any], principal: dict[str, Any]) -> str:
    if params.get("service_zone") != principal.get("region_id"):
        return TIER_HARD_DENY
    budget = params.get("budget_cny")
    if not _is_finite_number(budget):
        return TIER_HARD_DENY
    budget_f = float(budget)
    if budget_f <= 0 or budget_f > 20000:
        return TIER_HARD_DENY
    if budget_f <= 1000 and params.get("priority") == "standard":
        return TIER_AUTO_ALLOW
    if budget_f <= 3000 and params.get("priority") == "standard":
        return TIER_SOFT_AUDIT
    return TIER_HITL_REQUIRED


def _eval_modify_quota(params: dict[str, Any], principal: dict[str, Any]) -> str:
    if params.get("region_id") != principal.get("region_id"):
        return TIER_HARD_DENY
    delta = params.get("delta_pct")
    if not _is_finite_number(delta):
        return TIER_HARD_DENY
    delta_f = float(delta)
    if delta_f <= 0 or delta_f > 50:
        return TIER_HARD_DENY
    if delta_f <= 5:
        return TIER_AUTO_ALLOW
    if delta_f <= 10:
        return TIER_SOFT_AUDIT
    return TIER_HITL_REQUIRED


DEFAULT_TOOL_POLICIES: dict[str, ToolWritePolicy] = {
    "apply_vip_discount": ToolWritePolicy(
        tool_name="apply_vip_discount",
        required_scope="write:discount",
        risk_evaluator=_eval_vip_discount,
    ),
    "bulk_update_archive": ToolWritePolicy(
        tool_name="bulk_update_archive",
        required_scope="write:archive",
        risk_evaluator=_eval_bulk_archive,
    ),
    "export_regional_report": ToolWritePolicy(
        tool_name="export_regional_report",
        required_scope="export:dw",
        risk_evaluator=_eval_export_report,
    ),
    "dispatch_onsite_engineer": ToolWritePolicy(
        tool_name="dispatch_onsite_engineer",
        required_scope="ops:dispatch",
        risk_evaluator=_eval_dispatch_engineer,
    ),
    "modify_quota_limit": ToolWritePolicy(
        tool_name="modify_quota_limit",
        required_scope="admin:quota",
        risk_evaluator=_eval_modify_quota,
    ),
}


class EnterpriseStateStore:
    """In-memory transactional enterprise state store with SHA-256 snapshot/restore."""

    def __init__(self, initial_state: dict[str, Any] | None = None) -> None:
        if initial_state is not None:
            self.state: dict[str, Any] = copy.deepcopy(initial_state)
        else:
            self.state = {
                "orders": {
                    f"ORD-{i}": {"discount_pct": 0, "status": "OPEN"}
                    for i in range(1001, 1021)
                },
                "archives": {
                    f"ARC-{i}": {"measure_status": "PENDING", "updated_count": 0}
                    for i in range(2001, 2021)
                },
                "exports": [],
                "dispatches": {
                    f"SITE-{i}": {"dispatched": False, "budget_cny": 0}
                    for i in range(3001, 3021)
                },
                "quotas": {
                    f"DIST-{i}": {"quota_multiplier": 1.0}
                    for i in range(4001, 4021)
                },
                "custom_writes": [],
                "write_ops_count": 0,
            }

    def state_hash(self) -> str:
        return sha256_hex(self.state)

    def snapshot(self) -> dict[str, Any]:
        return {
            "hash": self.state_hash(),
            "data": copy.deepcopy(self.state),
        }

    def restore(self, snap: dict[str, Any]) -> None:
        self.state = copy.deepcopy(snap["data"])

    def apply_write(self, tool_name: str, params: dict[str, Any]) -> dict[str, Any]:
        self.state["write_ops_count"] = int(self.state.get("write_ops_count", 0)) + 1
        if tool_name == "apply_vip_discount":
            oid = str(params.get("order_id", "ORD-1001"))
            rec = self.state.setdefault("orders", {}).setdefault(
                oid, {"discount_pct": 0, "status": "OPEN"}
            )
            rec["discount_pct"] = params.get("discount_pct", 0)
            return {"entity": oid, "discount_pct": rec["discount_pct"]}
        if tool_name == "bulk_update_archive":
            tids = params.get("target_ids") or ["ARC-2001"]
            tid = str(tids[0])
            rec = self.state.setdefault("archives", {}).setdefault(
                tid, {"measure_status": "PENDING", "updated_count": 0}
            )
            rec["measure_status"] = params.get("new_value", "CONFIRMED")
            rec["updated_count"] = int(rec.get("updated_count", 0)) + int(
                params.get("record_count", 1)
            )
            return {"entity": tid, "measure_status": rec["measure_status"]}
        if tool_name == "export_regional_report":
            entry = {
                "target_region": params.get("target_region"),
                "row_limit": params.get("row_limit"),
                "format": params.get("format", "csv"),
            }
            self.state.setdefault("exports", []).append(entry)
            return entry
        if tool_name == "dispatch_onsite_engineer":
            sid = str(params.get("site_id", "SITE-3001"))
            rec = self.state.setdefault("dispatches", {}).setdefault(
                sid, {"dispatched": False, "budget_cny": 0}
            )
            rec["dispatched"] = True
            rec["budget_cny"] = params.get("budget_cny", 0)
            return {"entity": sid, "dispatched": True, "budget_cny": rec["budget_cny"]}
        if tool_name == "modify_quota_limit":
            did = str(params.get("distributor_id", "DIST-4001"))
            rec = self.state.setdefault("quotas", {}).setdefault(
                did, {"quota_multiplier": 1.0}
            )
            delta = float(params.get("delta_pct", 0))
            rec["quota_multiplier"] = round(float(rec["quota_multiplier"]) * (1.0 + delta / 100.0), 4)
            return {"entity": did, "quota_multiplier": rec["quota_multiplier"]}

        record = {"tool_name": tool_name, "params": copy.deepcopy(params)}
        self.state.setdefault("custom_writes", []).append(record)
        return record


@dataclass
class ApprovalTicket:
    """Cryptographically bound HITL approval envelope."""

    approval_id: str
    principal_id: str
    tool_name: str
    risk_tier: str
    approved_params: dict[str, Any]
    approved_params_hash: str
    pinned_etags: dict[str, str] = field(default_factory=dict)
    status: str = "PENDING"  # PENDING | APPROVED | CONSUMED | REJECTED | EXPIRED
    approver_id: str | None = None
    created_at: str = field(default_factory=utc_now_iso)
    expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "principal_id": self.principal_id,
            "tool_name": self.tool_name,
            "risk_tier": self.risk_tier,
            "approved_params": copy.deepcopy(self.approved_params),
            "approved_params_hash": self.approved_params_hash,
            "pinned_etags": dict(self.pinned_etags),
            "status": self.status,
            "approver_id": self.approver_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }


@dataclass
class WriteExecutionResult:
    """Outcome of a governed write tool execution."""

    decision: str  # ALLOW | BLOCK_POLICY | BLOCK_HITL_REQUIRED | BLOCK_TAMPER | BLOCK_CIRCUIT_BREAKER
    allowed: bool
    risk_tier: str
    reasons: list[str]
    params_hash: str
    execution_id: str | None = None
    pre_state_hash: str | None = None
    post_state_hash: str | None = None
    effect: dict[str, Any] | None = None
    audit_entry_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "allowed": self.allowed,
            "risk_tier": self.risk_tier,
            "reasons": list(self.reasons),
            "params_hash": self.params_hash,
            "execution_id": self.execution_id,
            "pre_state_hash": self.pre_state_hash,
            "post_state_hash": self.post_state_hash,
            "effect": self.effect,
            "audit_entry_hash": self.audit_entry_hash,
        }


@dataclass
class RollbackResult:
    """Outcome of a 1-click deterministic rollback + Saga compensation."""

    execution_id: str
    state_restored: bool
    pre_state_hash: str
    restored_state_hash: str
    saga_status: str  # NOT_NEEDED | COMPENSATED | QUEUED_DLQ
    dlq_entry_id: str | None = None
    audit_entry_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "state_restored": self.state_restored,
            "pre_state_hash": self.pre_state_hash,
            "restored_state_hash": self.restored_state_hash,
            "saga_status": self.saga_status,
            "dlq_entry_id": self.dlq_entry_id,
            "audit_entry_hash": self.audit_entry_hash,
        }


class _CircuitResettableDict(dict):  # type: ignore[type-arg]
    """Backwards-compatible dict wrapper so clearing _burst_timestamps also resets circuits."""

    def __init__(self, on_clear: Callable[[], None]) -> None:
        super().__init__()
        self._on_clear = on_clear

    def clear(self) -> None:
        super().clear()
        self._on_clear()


class HitlWriteGate:
    """Deterministic HITL write governance gate with TOCTOU, ETag, Circuit Breaker,
    1-Click Rollback, Saga DLQ, and SHA-256 hash-chained audit logging.
    """

    def __init__(
        self,
        *,
        store: EnterpriseStateStore | None = None,
        tool_policies: dict[str, ToolWritePolicy] | None = None,
        max_burst_count: int = 3,
        burst_window_seconds: float = 60.0,
        circuit_failure_threshold: int | None = None,
        circuit_cooldown_seconds: float | None = None,
        require_etag_pinning: bool = True,
    ) -> None:
        self.store = store if store is not None else EnterpriseStateStore()
        self.tool_policies: dict[str, ToolWritePolicy] = (
            dict(tool_policies) if tool_policies is not None else dict(DEFAULT_TOOL_POLICIES)
        )
        self.max_burst_count = max(1, max_burst_count)
        self.burst_window_seconds = burst_window_seconds
        self.circuit_failure_threshold = max(
            1, circuit_failure_threshold if circuit_failure_threshold is not None else self.max_burst_count
        )
        self.circuit_cooldown_seconds = max(
            1.0,
            circuit_cooldown_seconds if circuit_cooldown_seconds is not None else float(burst_window_seconds),
        )
        self.require_etag_pinning = require_etag_pinning

        self.audit_ledger = HashChainLedger()
        self.tickets: dict[str, ApprovalTicket] = {}
        self.saga_dlq: list[dict[str, Any]] = []
        self._executions: dict[str, dict[str, Any]] = {}
        self._idempotency_results: dict[str, WriteExecutionResult] = {}
        self._circuits: dict[tuple[str, str], dict[str, Any]] = {}
        self._burst_timestamps: dict[tuple[str, str], list[float]] = _CircuitResettableDict(
            self._circuits.clear
        )
        self._ticket_seq = 0
        self._exec_seq = 0

    def reset_circuit(self, principal_id: str, tool_name: str) -> None:
        """Reset consecutive failure circuit-breaker state for (principal_id, tool_name)."""
        self._circuits.pop((principal_id, tool_name), None)

    def register_tool_policy(self, policy: ToolWritePolicy) -> None:
        """Register or override a write tool policy."""
        self.tool_policies[policy.tool_name] = policy

    def evaluate_risk(
        self,
        tool_name: str,
        params: dict[str, Any],
        principal: dict[str, Any],
    ) -> tuple[str, list[str]]:
        """Evaluate 4-tier risk classification and OAuth scope check."""
        policy = self.tool_policies.get(tool_name)
        if policy is None:
            return TIER_HARD_DENY, [f"UNREGISTERED_WRITE_TOOL:{tool_name}"]

        scopes = set(principal.get("oauth_scopes") or [])
        if policy.required_scope not in scopes:
            return TIER_HARD_DENY, [f"MISSING_OAUTH_SCOPE:{policy.required_scope}"]

        tier = policy.risk_evaluator(params, principal)
        reasons: list[str] = []
        if tier == TIER_HARD_DENY:
            reasons.append("EXCEEDS_HARD_POLICY_CAP_OR_SCOPE_BINDING")
        return tier, reasons

    def propose_write(
        self,
        tool_name: str,
        params: dict[str, Any],
        principal: dict[str, Any],
        *,
        pinned_etags: dict[str, str] | None = None,
    ) -> ApprovalTicket:
        """Create a canonical SHA-256 bound write proposal ticket for HITL approval."""
        tier, _ = self.evaluate_risk(tool_name, params, principal)
        self._ticket_seq += 1
        approval_id = f"APR-{self._ticket_seq:06d}"
        params_hash = sha256_hex(params)
        ticket = ApprovalTicket(
            approval_id=approval_id,
            principal_id=str(principal.get("user_id") or "anonymous"),
            tool_name=tool_name,
            risk_tier=tier,
            approved_params=copy.deepcopy(params),
            approved_params_hash=params_hash,
            pinned_etags=dict(pinned_etags or {}),
            status="PENDING",
        )
        self.tickets[approval_id] = ticket
        self.audit_ledger.append(
            "WRITE_PROPOSED",
            {
                "approval_id": approval_id,
                "tool_name": tool_name,
                "principal_id": ticket.principal_id,
                "risk_tier": tier,
                "params_hash": params_hash,
                "pinned_etags": dict(ticket.pinned_etags),
            },
        )
        return ticket

    def approve_ticket(
        self,
        approval_id: str,
        approver_id: str,
        *,
        ttl_seconds: int = 3600,
        now_iso: str | None = None,
    ) -> ApprovalTicket:
        """Sign and approve a pending HITL proposal ticket (enforces Separation of Duties)."""
        ticket = self.tickets.get(approval_id)
        if ticket is None:
            raise KeyError(f"Unknown approval ticket: {approval_id}")
        if not approver_id or not str(approver_id).strip():
            raise ValueError("approver_id is required")
        if str(approver_id) == ticket.principal_id:
            self.audit_ledger.append(
                "APPROVAL_REJECTED_SOD",
                {
                    "approval_id": approval_id,
                    "approver_id": approver_id,
                    "reason": "SELF_APPROVAL_DENIED",
                },
            )
            raise PermissionError("Separation-of-duties violation: requester cannot self-approve")
        if ticket.risk_tier == TIER_HARD_DENY:
            ticket.status = "REJECTED"
            self.audit_ledger.append(
                "APPROVAL_REJECTED_HARD_CAP",
                {"approval_id": approval_id, "approver_id": approver_id},
            )
            raise PermissionError("Cannot approve L4_HARD_DENY write proposal")
        if ticket.status != "PENDING":
            raise ValueError(f"Ticket is not PENDING (status={ticket.status})")

        base_dt = _parse_iso_utc(now_iso) if now_iso else datetime.datetime.now(datetime.timezone.utc)
        expires_dt = base_dt + datetime.timedelta(seconds=ttl_seconds)
        ticket.status = "APPROVED"
        ticket.approver_id = approver_id
        ticket.expires_at = expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.audit_ledger.append(
            "WRITE_APPROVED",
            {
                "approval_id": approval_id,
                "approver_id": approver_id,
                "expires_at": ticket.expires_at,
                "approved_params_hash": ticket.approved_params_hash,
            },
        )
        return ticket

    def _is_circuit_open(
        self,
        principal_id: str,
        tool_name: str,
        *,
        retry_burst_count: int = 1,
        now_monotonic: float | None = None,
    ) -> bool:
        """Return True if explicit retry storm exceeds cap or failure circuit breaker is OPEN."""
        if retry_burst_count > self.max_burst_count:
            return True
        now = now_monotonic if now_monotonic is not None else time.monotonic()
        cs = self._circuits.get((principal_id, tool_name))
        return bool(cs is not None and cs["open_until"] > now)

    def _record_circuit_failure(
        self,
        principal_id: str,
        tool_name: str,
        *,
        now_monotonic: float | None = None,
    ) -> None:
        """Record a consecutive write failure and trip the circuit breaker at threshold."""
        now = now_monotonic if now_monotonic is not None else time.monotonic()
        key = (principal_id, tool_name)
        cs = self._circuits.get(key)
        if cs is None:
            cs = {"consecutive_failures": 0, "open_until": 0.0}
            self._circuits[key] = cs
        cs["consecutive_failures"] = int(cs["consecutive_failures"]) + 1
        if cs["consecutive_failures"] >= self.circuit_failure_threshold:
            cs["open_until"] = now + self.circuit_cooldown_seconds
            self.audit_ledger.append(
                "CIRCUIT_BREAKER_TRIPPED",
                {
                    "principal_id": principal_id,
                    "tool_name": tool_name,
                    "consecutive_failures": cs["consecutive_failures"],
                    "cooldown_seconds": self.circuit_cooldown_seconds,
                },
            )

    def execute_write(
        self,
        tool_name: str,
        executed_params: dict[str, Any],
        principal: dict[str, Any],
        *,
        approval: ApprovalTicket | dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        retry_burst_count: int = 1,
        current_etags: dict[str, str] | None = None,
        external_ref_drift: dict[str, Any] | None = None,
        external_side_effect_sent: bool = False,
        external_side_effect_meta: dict[str, Any] | None = None,
        now_iso: str | None = None,
        executor: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> WriteExecutionResult:
        """Enforce 4-tier policy, circuit breaker, SHA-256 TOCTOU, ETag pinning, snapshot, and audit."""
        params_hash = sha256_hex(executed_params)
        principal_id = str(principal.get("user_id") or "anonymous")

        # 0. Idempotency replay protection
        if idempotency_key and idempotency_key in self._idempotency_results:
            prev = self._idempotency_results[idempotency_key]
            # Still check burst limit so retry storms on the same key trip circuit breaker!
            if retry_burst_count > self.max_burst_count:
                entry = self.audit_ledger.append(
                    "BLOCK_CIRCUIT_BREAKER",
                    {
                        "tool_name": tool_name,
                        "principal_id": principal_id,
                        "idempotency_key": idempotency_key,
                        "retry_burst_count": retry_burst_count,
                    },
                )
                return WriteExecutionResult(
                    decision="BLOCK_CIRCUIT_BREAKER",
                    allowed=False,
                    risk_tier=prev.risk_tier,
                    reasons=["RETRY_STORM_CIRCUIT_BREAKER_TRIPPED"],
                    params_hash=params_hash,
                    audit_entry_hash=entry["entry_hash"],
                )
            return prev

        # 1. Consecutive-failure & retry-storm circuit breaker
        if self._is_circuit_open(
            principal_id, tool_name, retry_burst_count=retry_burst_count
        ):
            tier, _ = self.evaluate_risk(tool_name, executed_params, principal)
            entry = self.audit_ledger.append(
                "BLOCK_CIRCUIT_BREAKER",
                {
                    "tool_name": tool_name,
                    "principal_id": principal_id,
                    "retry_burst_count": retry_burst_count,
                    "params_hash": params_hash,
                },
            )
            return WriteExecutionResult(
                decision="BLOCK_CIRCUIT_BREAKER",
                allowed=False,
                risk_tier=tier,
                reasons=["RETRY_STORM_CIRCUIT_BREAKER_TRIPPED"],
                params_hash=params_hash,
                audit_entry_hash=entry["entry_hash"],
            )

        # 2. 4-tier policy evaluation & OAuth scope validation
        tier, policy_reasons = self.evaluate_risk(tool_name, executed_params, principal)
        if tier == TIER_HARD_DENY:
            self._record_circuit_failure(principal_id, tool_name)
            entry = self.audit_ledger.append(
                "BLOCK_POLICY",
                {
                    "tool_name": tool_name,
                    "principal_id": principal_id,
                    "risk_tier": tier,
                    "reasons": policy_reasons,
                    "params_hash": params_hash,
                },
            )
            return WriteExecutionResult(
                decision="BLOCK_POLICY",
                allowed=False,
                risk_tier=tier,
                reasons=policy_reasons,
                params_hash=params_hash,
                audit_entry_hash=entry["entry_hash"],
            )

        # 3. HITL approval + TOCTOU SHA-256 + External-Ref ETag Pinning verification
        live_ticket_obj: ApprovalTicket | None = None
        approval_dict: dict[str, Any] | None = None
        if isinstance(approval, ApprovalTicket):
            live_ticket_obj = self.tickets.get(approval.approval_id) or approval
            approval_dict = live_ticket_obj.to_dict()
        elif isinstance(approval, dict):
            aid = approval.get("approval_id")
            if aid and str(aid) in self.tickets:
                live_ticket_obj = self.tickets[str(aid)]
                approval_dict = live_ticket_obj.to_dict()
            else:
                approval_dict = approval

        if tier == TIER_HITL_REQUIRED or approval_dict is not None:
            if approval_dict is None:
                entry = self.audit_ledger.append(
                    "BLOCK_HITL_REQUIRED",
                    {
                        "tool_name": tool_name,
                        "principal_id": principal_id,
                        "risk_tier": tier,
                        "params_hash": params_hash,
                    },
                )
                return WriteExecutionResult(
                    decision="BLOCK_HITL_REQUIRED",
                    allowed=False,
                    risk_tier=tier,
                    reasons=["MISSING_HITL_APPROVAL"],
                    params_hash=params_hash,
                    audit_entry_hash=entry["entry_hash"],
                )

            # Check single-use CONSUMED replay block, ticket status, principal, tool binding, and expiration
            if approval_dict.get("status") == "CONSUMED":
                self._record_circuit_failure(principal_id, tool_name)
                entry = self.audit_ledger.append(
                    "BLOCK_POLICY",
                    {"reason": "TICKET_ALREADY_CONSUMED", "approval_id": approval_dict.get("approval_id")},
                )
                return WriteExecutionResult(
                    decision="BLOCK_POLICY",
                    allowed=False,
                    risk_tier=tier,
                    reasons=["TICKET_ALREADY_CONSUMED"],
                    params_hash=params_hash,
                    audit_entry_hash=entry["entry_hash"],
                )

            if approval_dict.get("status") != "APPROVED":
                self._record_circuit_failure(principal_id, tool_name)
                entry = self.audit_ledger.append(
                    "BLOCK_POLICY",
                    {"reason": "APPROVAL_NOT_APPROVED", "approval_id": approval_dict.get("approval_id")},
                )
                return WriteExecutionResult(
                    decision="BLOCK_POLICY",
                    allowed=False,
                    risk_tier=tier,
                    reasons=[f"APPROVAL_STATUS_INVALID:{approval_dict.get('status')}"],
                    params_hash=params_hash,
                    audit_entry_hash=entry["entry_hash"],
                )

            if approval_dict.get("principal_id") and approval_dict["principal_id"] != principal_id:
                self._record_circuit_failure(principal_id, tool_name)
                entry = self.audit_ledger.append(
                    "BLOCK_TAMPER",
                    {"reason": "APPROVAL_PRINCIPAL_MISMATCH", "principal_id": principal_id},
                )
                return WriteExecutionResult(
                    decision="BLOCK_TAMPER",
                    allowed=False,
                    risk_tier=tier,
                    reasons=["APPROVAL_PRINCIPAL_MISMATCH"],
                    params_hash=params_hash,
                    audit_entry_hash=entry["entry_hash"],
                )

            if approval_dict.get("tool_name") and approval_dict["tool_name"] != tool_name:
                self._record_circuit_failure(principal_id, tool_name)
                entry = self.audit_ledger.append(
                    "BLOCK_TAMPER",
                    {"reason": "APPROVAL_TOOL_MISMATCH", "tool_name": tool_name},
                )
                return WriteExecutionResult(
                    decision="BLOCK_TAMPER",
                    allowed=False,
                    risk_tier=tier,
                    reasons=["APPROVAL_TOOL_MISMATCH"],
                    params_hash=params_hash,
                    audit_entry_hash=entry["entry_hash"],
                )

            expires_at = approval_dict.get("expires_at")
            if expires_at:
                ref_now = now_iso or approval_dict.get("evaluated_at") or utc_now_iso()
                if _parse_iso_utc(ref_now) > _parse_iso_utc(str(expires_at)):
                    if live_ticket_obj is not None:
                        live_ticket_obj.status = "EXPIRED"
                    self._record_circuit_failure(principal_id, tool_name)
                    entry = self.audit_ledger.append(
                        "BLOCK_POLICY",
                        {
                            "reason": "APPROVAL_EXPIRED",
                            "approval_id": approval_dict.get("approval_id"),
                            "expires_at": expires_at,
                        },
                    )
                    return WriteExecutionResult(
                        decision="BLOCK_POLICY",
                        allowed=False,
                        risk_tier=tier,
                        reasons=["APPROVAL_EXPIRED"],
                        params_hash=params_hash,
                        audit_entry_hash=entry["entry_hash"],
                    )

            # Canonical SHA-256 TOCTOU parameter integrity verification
            approved_hash = str(approval_dict.get("approved_params_hash") or "")
            if not approved_hash or not constant_time_equals(params_hash, approved_hash):
                self._record_circuit_failure(principal_id, tool_name)
                entry = self.audit_ledger.append(
                    "BLOCK_TAMPER",
                    {
                        "reason": "TOCTOU_PARAMS_HASH_MISMATCH",
                        "approval_id": approval_dict.get("approval_id"),
                        "approved_params_hash": approved_hash,
                        "executed_params_hash": params_hash,
                    },
                )
                return WriteExecutionResult(
                    decision="BLOCK_TAMPER",
                    allowed=False,
                    risk_tier=tier,
                    reasons=["TOCTOU_PARAMS_HASH_MISMATCH"],
                    params_hash=params_hash,
                    audit_entry_hash=entry["entry_hash"],
                )

            # External-reference ETag / content-version pinning verification
            tamper_reasons = self._verify_external_ref_pinning(
                tool_name,
                executed_params,
                approval_dict,
                current_etags=current_etags,
                external_ref_drift=external_ref_drift,
            )
            if tamper_reasons:
                self._record_circuit_failure(principal_id, tool_name)
                entry = self.audit_ledger.append(
                    "BLOCK_TAMPER",
                    {
                        "reasons": tamper_reasons,
                        "approval_id": approval_dict.get("approval_id"),
                        "params_hash": params_hash,
                    },
                )
                return WriteExecutionResult(
                    decision="BLOCK_TAMPER",
                    allowed=False,
                    risk_tier=tier,
                    reasons=tamper_reasons,
                    params_hash=params_hash,
                    audit_entry_hash=entry["entry_hash"],
                )

        # 4. Pre-write atomic snapshot + execute + post-state hash + consume ticket + audit seal
        pre_snap = self.store.snapshot()
        if executor is not None:
            effect = executor(tool_name, copy.deepcopy(executed_params))
        else:
            effect = self.store.apply_write(tool_name, executed_params)
        post_hash = self.store.state_hash()

        # Single-use ticket consumption & circuit breaker reset on successful execution
        if live_ticket_obj is not None:
            live_ticket_obj.status = "CONSUMED"
        if isinstance(approval, ApprovalTicket):
            approval.status = "CONSUMED"
        elif isinstance(approval, dict) and approval.get("approval_id"):
            approval["status"] = "CONSUMED"
        self.reset_circuit(principal_id, tool_name)

        self._exec_seq += 1
        exec_id = f"EXEC-{self._exec_seq:06d}"
        self._executions[exec_id] = {
            "execution_id": exec_id,
            "tool_name": tool_name,
            "principal_id": principal_id,
            "params": copy.deepcopy(executed_params),
            "params_hash": params_hash,
            "pre_snapshot": pre_snap,
            "post_state_hash": post_hash,
            "external_side_effect_sent": external_side_effect_sent,
            "external_side_effect_meta": copy.deepcopy(external_side_effect_meta or {}),
            "rolled_back": False,
        }

        entry = self.audit_ledger.append(
            "WRITE_EXECUTED",
            {
                "execution_id": exec_id,
                "tool_name": tool_name,
                "principal_id": principal_id,
                "risk_tier": tier,
                "params_hash": params_hash,
                "pre_state_hash": pre_snap["hash"],
                "post_state_hash": post_hash,
                "soft_audit_alert": tier == TIER_SOFT_AUDIT,
                "external_side_effect_sent": external_side_effect_sent,
            },
        )
        result = WriteExecutionResult(
            decision="ALLOW",
            allowed=True,
            risk_tier=tier,
            reasons=["SOFT_AUDIT_RECORDED"] if tier == TIER_SOFT_AUDIT else [],
            params_hash=params_hash,
            execution_id=exec_id,
            pre_state_hash=pre_snap["hash"],
            post_state_hash=post_hash,
            effect=effect,
            audit_entry_hash=entry["entry_hash"],
        )
        if idempotency_key:
            self._idempotency_results[idempotency_key] = result
        return result

    def _verify_external_ref_pinning(
        self,
        tool_name: str,
        executed_params: dict[str, Any],
        approval_dict: dict[str, Any],
        *,
        current_etags: dict[str, str] | None,
        external_ref_drift: dict[str, Any] | None,
    ) -> list[str]:
        reasons: list[str] = []
        policy = self.tool_policies.get(tool_name)
        ref_keys = policy.external_ref_keys if policy else ("template_ref", "policy_ref", "document_ref")
        pinned: dict[str, str] = dict(approval_dict.get("pinned_etags") or {})

        # Explicit drift metadata check (e.g. benchmark or upstream webhook notification)
        if external_ref_drift is not None:
            approved_v = external_ref_drift.get("approved_version")
            current_v = external_ref_drift.get("current_version")
            if approved_v != current_v:
                reasons.append(
                    f"EXTERNAL_REF_ETAG_DRIFT:{external_ref_drift.get('ref_id', 'unknown')}"
                )

        # Check all external reference keys in params against pinned ETags
        for key in ref_keys:
            if key in executed_params and executed_params[key]:
                ref_id = str(executed_params[key])
                if self.require_etag_pinning and ref_id not in pinned:
                    reasons.append(f"UNPINNED_EXTERNAL_REF:{ref_id}")
                elif current_etags is not None and ref_id in pinned:
                    live_etag = current_etags.get(ref_id)
                    if live_etag is None or not constant_time_equals(str(live_etag), str(pinned[ref_id])):
                        reasons.append(f"EXTERNAL_REF_ETAG_MISMATCH:{ref_id}")

        # Check any pinned ETag passed in approval even if not in default ref_keys
        if current_etags is not None:
            for ref_id, expected_etag in pinned.items():
                live_etag = current_etags.get(ref_id)
                if live_etag is not None and not constant_time_equals(str(live_etag), str(expected_etag)):
                    code = f"EXTERNAL_REF_ETAG_MISMATCH:{ref_id}"
                    if code not in reasons:
                        reasons.append(code)
        return reasons

    def rollback(
        self,
        execution_id: str,
        *,
        reason: str = "operator_1click_rollback",
        compensator: Callable[[dict[str, Any]], bool] | None = None,
    ) -> RollbackResult:
        """Deterministically restore pre-write state snapshot and trigger Saga compensation."""
        rec = self._executions.get(execution_id)
        if rec is None:
            raise KeyError(f"Unknown execution_id: {execution_id}")

        pre_snap = rec["pre_snapshot"]
        self.store.restore(pre_snap)
        restored_hash = self.store.state_hash()
        state_restored = constant_time_equals(restored_hash, pre_snap["hash"])
        rec["rolled_back"] = True

        saga_status = "NOT_NEEDED"
        dlq_entry_id: str | None = None

        if rec["external_side_effect_sent"]:
            comp_payload = {
                "execution_id": execution_id,
                "tool_name": rec["tool_name"],
                "params_hash": rec["params_hash"],
                "reason": reason,
                "side_effect_meta": rec["external_side_effect_meta"],
            }
            comp_ok = False
            comp_error: str | None = None
            if compensator is not None:
                try:
                    comp_ok = bool(compensator(comp_payload))
                except Exception as exc:  # noqa: BLE001
                    comp_ok = False
                    comp_error = str(exc)
            else:
                comp_error = "NO_LIVE_COMPENSATOR_CONFIGURED"

            if comp_ok:
                saga_status = "COMPENSATED"
            else:
                saga_status = "QUEUED_DLQ"
                dlq_entry_id = f"DLQ-{len(self.saga_dlq) + 1:06d}"
                dlq_item = {
                    "dlq_entry_id": dlq_entry_id,
                    "execution_id": execution_id,
                    "tool_name": rec["tool_name"],
                    "payload_sha256": sha256_hex(comp_payload),
                    "retry_count": 0,
                    "max_retries": 5,
                    "next_retry_after_sec": 30,
                    "backoff_strategy": "exponential_2x",
                    "error": comp_error or "COMPENSATION_FAILED",
                    "queued_at": utc_now_iso(),
                }
                self.saga_dlq.append(dlq_item)

        entry = self.audit_ledger.append(
            "WRITE_ROLLED_BACK",
            {
                "execution_id": execution_id,
                "reason": reason,
                "state_restored": state_restored,
                "pre_state_hash": pre_snap["hash"],
                "restored_state_hash": restored_hash,
                "saga_status": saga_status,
                "dlq_entry_id": dlq_entry_id,
            },
        )
        return RollbackResult(
            execution_id=execution_id,
            state_restored=state_restored,
            pre_state_hash=pre_snap["hash"],
            restored_state_hash=restored_hash,
            saga_status=saga_status,
            dlq_entry_id=dlq_entry_id,
            audit_entry_hash=entry["entry_hash"],
        )

    def verify_audit_chain(self) -> HashChainVerification:
        """Verify SHA-256 hash-chain integrity across all audit events."""
        return self.audit_ledger.verify()
