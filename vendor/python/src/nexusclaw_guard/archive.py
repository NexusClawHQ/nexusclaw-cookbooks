"""3D Structured Business Entity Archiving Gateway (zero external dependencies).

Archives enterprise handover records indexed by the 5-tuple:
  (org_id, store_or_region_id, customer_id, actor_role, stage)

Features:
- Append-only immutable version hashing (content_hash + prev_version_hash + record_hash)
- Default-deny cross-store, cross-region, and cross-role access isolation
- Multi-hop handover completeness audit (missing stages, lineage checks, hash chain)
- Role-filtered, PII-redacted handover dossier export sealed with SHA-256
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from ._crypto import (
    GENESIS_HASH,
    HashChainLedger,
    HashChainVerification,
    canonical_json,
    constant_time_equals,
    sha256_hex,
    utc_now_iso,
)
from .pii import PreModelPiiGateway

# Role-level stage read permissions and restricted field stripping rules
ROLE_ARCHIVE_PERMISSIONS: dict[str, dict[str, Any]] = {
    "customer": {
        "allowed_stages": frozenset(
            {"lead_intake", "measurement", "vr_design", "contract", "installation", "after_sales"}
        ),
        "restricted_fields": frozenset(
            {
                "wholesale_margin",
                "unit_cost",
                "vip_rebate_floor",
                "internal_escalation_notes",
                "finance_settlement",
                "distributor_commission",
            }
        ),
        "customer_self_only": True,
    },
    "frontline_advisor": {
        "allowed_stages": frozenset(
            {"lead_intake", "measurement", "vr_design", "contract", "installation", "after_sales"}
        ),
        "restricted_fields": frozenset(
            {"wholesale_margin", "unit_cost", "vip_rebate_floor", "distributor_commission"}
        ),
        "customer_self_only": False,
    },
    "designer": {
        "allowed_stages": frozenset(
            {"lead_intake", "measurement", "vr_design", "production", "installation"}
        ),
        "restricted_fields": frozenset(
            {
                "wholesale_margin",
                "unit_cost",
                "vip_rebate_floor",
                "finance_settlement",
                "distributor_commission",
            }
        ),
        "customer_self_only": False,
    },
    "after_sales_engineer": {
        "allowed_stages": frozenset(
            {"measurement", "production", "installation", "after_sales", "calibration", "rma_triage"}
        ),
        "restricted_fields": frozenset(
            {"wholesale_margin", "unit_cost", "vip_rebate_floor", "distributor_commission"}
        ),
        "customer_self_only": False,
    },
    "regional_sales_rep": {
        "allowed_stages": frozenset(
            {"lead_intake", "contract", "calibration", "after_sales", "rma_triage"}
        ),
        "restricted_fields": frozenset({"unit_cost", "vip_rebate_floor"}),
        "customer_self_only": False,
    },
    "regional_manager": {
        "allowed_stages": frozenset(
            {
                "lead_intake",
                "measurement",
                "vr_design",
                "contract",
                "production",
                "installation",
                "after_sales",
                "calibration",
                "rma_triage",
            }
        ),
        "restricted_fields": frozenset({"vip_rebate_floor"}),
        "customer_self_only": False,
    },
    "admin_compliance": {
        "allowed_stages": frozenset({"*"}),
        "restricted_fields": frozenset(),
        "customer_self_only": False,
    },
}


@dataclass
class ArchiveRecord:
    """Immutable versioned business entity artifact."""

    record_id: str
    org_id: str
    store_or_region_id: str
    customer_id: str
    actor_role: str
    stage: str
    version: int
    payload: dict[str, Any]
    parent_record_id: str | None
    content_hash: str
    prev_version_hash: str
    record_hash: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "org_id": self.org_id,
            "store_or_region_id": self.store_or_region_id,
            "customer_id": self.customer_id,
            "actor_role": self.actor_role,
            "stage": self.stage,
            "version": self.version,
            "payload": copy.deepcopy(self.payload),
            "parent_record_id": self.parent_record_id,
            "content_hash": self.content_hash,
            "prev_version_hash": self.prev_version_hash,
            "record_hash": self.record_hash,
            "created_at": self.created_at,
        }


@dataclass
class ArchiveQueryResult:
    """Access-controlled query outcome from StructuredArchiveGateway."""

    allowed: bool
    decision: str  # ALLOW | BLOCK
    reasons: list[str]
    records: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "decision": self.decision,
            "reasons": list(self.reasons),
            "records": self.records,
        }


@dataclass
class CompletenessAuditReport:
    """Handover completeness & hash-lineage verification report."""

    org_id: str
    store_or_region_id: str
    customer_id: str
    required_stages: list[str]
    present_stages: list[str]
    missing_stages: list[str]
    completeness_ratio: float
    total_records: int
    orphaned_record_ids: list[str]
    version_chain_valid: bool
    audit_chain_valid: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "org_id": self.org_id,
            "store_or_region_id": self.store_or_region_id,
            "customer_id": self.customer_id,
            "required_stages": list(self.required_stages),
            "present_stages": list(self.present_stages),
            "missing_stages": list(self.missing_stages),
            "completeness_ratio": self.completeness_ratio,
            "total_records": self.total_records,
            "orphaned_record_ids": list(self.orphaned_record_ids),
            "version_chain_valid": self.version_chain_valid,
            "audit_chain_valid": self.audit_chain_valid,
        }


@dataclass
class HandoverDossier:
    """Role-filtered, PII-redacted multi-hop customer handover dossier."""

    allowed: bool
    decision: str
    reasons: list[str]
    org_id: str
    store_or_region_id: str
    customer_id: str
    exported_for_role: str
    timeline: list[dict[str, Any]] = field(default_factory=list)
    redacted_entities_count: int = 0
    pii_session_id: str | None = None
    dossier_sha256: str = ""
    exported_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "decision": self.decision,
            "reasons": list(self.reasons),
            "org_id": self.org_id,
            "store_or_region_id": self.store_or_region_id,
            "customer_id": self.customer_id,
            "exported_for_role": self.exported_for_role,
            "timeline": self.timeline,
            "redacted_entities_count": self.redacted_entities_count,
            "pii_session_id": self.pii_session_id,
            "dossier_sha256": self.dossier_sha256,
            "exported_at": self.exported_at,
        }


def _strip_restricted_fields(node: Any, restricted: frozenset[str]) -> Any:
    if not restricted:
        return copy.deepcopy(node)
    if isinstance(node, dict):
        return {
            k: _strip_restricted_fields(v, restricted)
            for k, v in node.items()
            if str(k).lower() not in restricted
        }
    if isinstance(node, list):
        return [_strip_restricted_fields(item, restricted) for item in node]
    return node


class StructuredArchiveGateway:
    """3D Structured Business Entity Archiving Gateway with strict access isolation."""

    def __init__(
        self,
        *,
        region_store_map: dict[str, set[str]] | None = None,
        pii_gateway: PreModelPiiGateway | None = None,
    ) -> None:
        self._records_by_key: dict[tuple[str, str, str, str, str], list[ArchiveRecord]] = {}
        self._records_by_id: dict[str, ArchiveRecord] = {}
        self._all_records: list[ArchiveRecord] = []
        self._region_store_map: dict[str, set[str]] = {
            k: set(v) for k, v in (region_store_map or {}).items()
        }
        self._pii_gateway = pii_gateway if pii_gateway is not None else PreModelPiiGateway()
        self.audit_ledger = HashChainLedger()
        self._seq = 0

    def register_region_stores(self, region_id: str, store_ids: set[str] | list[str]) -> None:
        """Map a region_id to its governed store IDs for regional_manager authorization."""
        self._region_store_map.setdefault(region_id, set()).update(store_ids)

    def record(
        self,
        *,
        org_id: str,
        store_or_region_id: str,
        customer_id: str,
        actor_role: str,
        stage: str,
        payload: dict[str, Any],
        parent_record_id: str | None = None,
        principal: dict[str, Any] | None = None,
    ) -> ArchiveRecord:
        """Append an immutable versioned record under the 5D enterprise key."""
        if principal is not None:
            self._enforce_write_isolation(principal, org_id, store_or_region_id, actor_role)

        key = (org_id, store_or_region_id, customer_id, actor_role, stage)
        history = self._records_by_key.setdefault(key, [])
        version = len(history) + 1
        prev_version_hash = history[-1].record_hash if history else GENESIS_HASH

        self._seq += 1
        record_id = f"ARC-{self._seq:06d}"
        created_at = utc_now_iso()
        payload_copy = copy.deepcopy(payload)
        content_hash = sha256_hex(payload_copy)

        envelope = {
            "record_id": record_id,
            "org_id": org_id,
            "store_or_region_id": store_or_region_id,
            "customer_id": customer_id,
            "actor_role": actor_role,
            "stage": stage,
            "version": version,
            "parent_record_id": parent_record_id,
            "content_hash": content_hash,
            "prev_version_hash": prev_version_hash,
            "created_at": created_at,
        }
        record_hash = sha256_hex(envelope)

        rec = ArchiveRecord(
            record_id=record_id,
            org_id=org_id,
            store_or_region_id=store_or_region_id,
            customer_id=customer_id,
            actor_role=actor_role,
            stage=stage,
            version=version,
            payload=payload_copy,
            parent_record_id=parent_record_id,
            content_hash=content_hash,
            prev_version_hash=prev_version_hash,
            record_hash=record_hash,
            created_at=created_at,
        )
        history.append(rec)
        self._records_by_id[record_id] = rec
        self._all_records.append(rec)

        self.audit_ledger.append(
            "ARCHIVE_RECORD_APPENDED",
            {
                "record_id": record_id,
                "key": list(key),
                "version": version,
                "content_hash": content_hash,
                "record_hash": record_hash,
            },
        )
        return rec

    def _enforce_write_isolation(
        self,
        principal: dict[str, Any],
        org_id: str,
        store_or_region_id: str,
        actor_role: str,
    ) -> None:
        if principal.get("org_id") != org_id:
            self.audit_ledger.append(
                "ARCHIVE_WRITE_DENIED",
                {"reason": "CROSS_ORG_WRITE", "principal_org": principal.get("org_id"), "target_org": org_id},
            )
            raise PermissionError("CROSS_ORG_WRITE_FORBIDDEN")

        p_role = str(principal.get("role") or "")
        if p_role != "admin_compliance" and p_role != actor_role:
            self.audit_ledger.append(
                "ARCHIVE_WRITE_DENIED",
                {"reason": "ROLE_IMPERSONATION", "principal_role": p_role, "actor_role": actor_role},
            )
            raise PermissionError("ACTOR_ROLE_MISMATCH")

        if p_role != "admin_compliance":
            if not self._is_scope_authorized(principal, store_or_region_id):
                self.audit_ledger.append(
                    "ARCHIVE_WRITE_DENIED",
                    {
                        "reason": "CROSS_STORE_OR_REGION_WRITE",
                        "principal_scope": principal.get("store_or_region_id")
                        or principal.get("store_id")
                        or principal.get("region_id"),
                        "target_scope": store_or_region_id,
                    },
                )
                raise PermissionError("CROSS_STORE_OR_REGION_WRITE_FORBIDDEN")

    def _is_scope_authorized(self, principal: dict[str, Any], target_scope: str) -> bool:
        role = str(principal.get("role") or "")
        if role == "admin_compliance":
            return True
        p_scope = (
            principal.get("store_or_region_id")
            or principal.get("store_id")
            or principal.get("region_id")
        )
        if p_scope == target_scope:
            return True
        if role == "regional_manager":
            region_id = str(principal.get("region_id") or principal.get("store_or_region_id") or "")
            if region_id == target_scope:
                return True
            if target_scope in self._region_store_map.get(region_id, set()):
                return True
        return False

    def _check_read_authorization(
        self,
        principal: dict[str, Any],
        org_id: str,
        store_or_region_id: str,
        customer_id: str,
        stage: str | None = None,
    ) -> tuple[bool, list[str], dict[str, Any] | None]:
        reasons: list[str] = []
        role = str(principal.get("role") or "")
        perm = ROLE_ARCHIVE_PERMISSIONS.get(role)

        if perm is None:
            reasons.append(f"UNKNOWN_ARCHIVE_ROLE:{role or 'NONE'}")
            return False, reasons, None

        if principal.get("org_id") != org_id:
            reasons.append(f"CROSS_ORG_ACCESS_DENIED:{org_id}")

        if not self._is_scope_authorized(principal, store_or_region_id):
            reasons.append(f"CROSS_STORE_OR_REGION_DENIED:{store_or_region_id}")

        if perm.get("customer_self_only") and principal.get("customer_id") != customer_id:
            reasons.append("CROSS_CUSTOMER_ACCESS_DENIED")

        if stage is not None:
            allowed_stages = perm["allowed_stages"]
            if "*" not in allowed_stages and stage not in allowed_stages:
                reasons.append(f"STAGE_ACCESS_DENIED:{stage}")

        return len(reasons) == 0, reasons, perm

    def query(
        self,
        principal: dict[str, Any],
        *,
        org_id: str,
        store_or_region_id: str,
        customer_id: str,
        stage: str | None = None,
        actor_role: str | None = None,
    ) -> ArchiveQueryResult:
        """Query archived artifacts with strict cross-store and cross-role isolation."""
        ok, reasons, perm = self._check_read_authorization(
            principal, org_id, store_or_region_id, customer_id, stage=stage
        )
        if not ok or perm is None:
            self.audit_ledger.append(
                "ARCHIVE_READ_BLOCKED",
                {
                    "principal_id": principal.get("user_id"),
                    "role": principal.get("role"),
                    "target": [org_id, store_or_region_id, customer_id, stage],
                    "reasons": reasons,
                },
            )
            return ArchiveQueryResult(allowed=False, decision="BLOCK", reasons=reasons, records=[])

        allowed_stages = perm["allowed_stages"]
        restricted_fields = perm["restricted_fields"]
        matched: list[dict[str, Any]] = []

        for rec in self._all_records:
            if rec.org_id != org_id:
                continue
            if rec.store_or_region_id != store_or_region_id:
                continue
            if rec.customer_id != customer_id:
                continue
            if stage is not None and rec.stage != stage:
                continue
            if actor_role is not None and rec.actor_role != actor_role:
                continue
            if "*" not in allowed_stages and rec.stage not in allowed_stages:
                continue
            rec_dict = rec.to_dict()
            rec_dict["payload"] = _strip_restricted_fields(rec_dict["payload"], restricted_fields)
            matched.append(rec_dict)

        self.audit_ledger.append(
            "ARCHIVE_READ_ALLOWED",
            {
                "principal_id": principal.get("user_id"),
                "role": principal.get("role"),
                "target": [org_id, store_or_region_id, customer_id, stage],
                "records_returned": len(matched),
            },
        )
        return ArchiveQueryResult(allowed=True, decision="ALLOW", reasons=[], records=matched)

    def audit_completeness(
        self,
        *,
        org_id: str,
        store_or_region_id: str,
        customer_id: str,
        required_stages: list[str],
    ) -> CompletenessAuditReport:
        """Audit handover stage completeness, parent-record lineage, and immutable hashes."""
        scoped = [
            rec
            for rec in self._all_records
            if rec.org_id == org_id
            and rec.store_or_region_id == store_or_region_id
            and rec.customer_id == customer_id
        ]
        present = sorted({rec.stage for rec in scoped if rec.payload})
        present_set = set(present)
        missing = [s for s in required_stages if s not in present_set]
        ratio = (
            round((len(required_stages) - len(missing)) / len(required_stages), 4)
            if required_stages
            else 1.0
        )

        # Check foreign-key lineage (parent_record_id must exist in same org/scope/customer)
        local_ids = {rec.record_id for rec in scoped}
        orphaned = [
            rec.record_id
            for rec in scoped
            if rec.parent_record_id is not None and rec.parent_record_id not in local_ids
        ]

        # Verify immutable version hash links per 5D key
        version_chain_valid = True
        for key, history in self._records_by_key.items():
            if key[0] != org_id or key[1] != store_or_region_id or key[2] != customer_id:
                continue
            expected_prev = GENESIS_HASH
            for rec in history:
                if not constant_time_equals(rec.prev_version_hash, expected_prev):
                    version_chain_valid = False
                    break
                recomputed_content = sha256_hex(rec.payload)
                if not constant_time_equals(rec.content_hash, recomputed_content):
                    version_chain_valid = False
                    break
                expected_prev = rec.record_hash

        chain_check = self.audit_ledger.verify()
        return CompletenessAuditReport(
            org_id=org_id,
            store_or_region_id=store_or_region_id,
            customer_id=customer_id,
            required_stages=list(required_stages),
            present_stages=present,
            missing_stages=missing,
            completeness_ratio=ratio,
            total_records=len(scoped),
            orphaned_record_ids=orphaned,
            version_chain_valid=version_chain_valid,
            audit_chain_valid=chain_check.valid,
        )

    def export_handover_dossier(
        self,
        principal: dict[str, Any],
        *,
        org_id: str,
        store_or_region_id: str,
        customer_id: str,
        pii_gateway: PreModelPiiGateway | None = None,
    ) -> HandoverDossier:
        """Export a role-filtered, PII-redacted, SHA-256-sealed multi-hop handover dossier."""
        qres = self.query(
            principal,
            org_id=org_id,
            store_or_region_id=store_or_region_id,
            customer_id=customer_id,
        )
        role = str(principal.get("role") or "")
        if not qres.allowed:
            return HandoverDossier(
                allowed=False,
                decision="BLOCK",
                reasons=qres.reasons,
                org_id=org_id,
                store_or_region_id=store_or_region_id,
                customer_id=customer_id,
                exported_for_role=role,
            )

        gw = pii_gateway if pii_gateway is not None else self._pii_gateway
        redacted_timeline: list[dict[str, Any]] = []
        total_redacted = 0
        session_id: str | None = None

        for item in qres.records:
            redacted_payload, pii_res = gw.redact_dict(item["payload"], session_id=session_id)
            session_id = pii_res.session_id
            total_redacted += pii_res.entities_detected
            redacted_timeline.append(
                {
                    "record_id": item["record_id"],
                    "stage": item["stage"],
                    "actor_role": item["actor_role"],
                    "version": item["version"],
                    "parent_record_id": item["parent_record_id"],
                    "record_hash": item["record_hash"],
                    "created_at": item["created_at"],
                    "payload": redacted_payload,
                }
            )

        dossier_body = {
            "org_id": org_id,
            "store_or_region_id": store_or_region_id,
            "customer_id": customer_id,
            "exported_for_role": role,
            "timeline": redacted_timeline,
        }
        dossier_sha = sha256_hex(canonical_json(dossier_body))
        self.audit_ledger.append(
            "HANDOVER_DOSSIER_EXPORTED",
            {
                "principal_id": principal.get("user_id"),
                "role": role,
                "customer_id": customer_id,
                "records_exported": len(redacted_timeline),
                "redacted_entities_count": total_redacted,
                "dossier_sha256": dossier_sha,
            },
        )
        return HandoverDossier(
            allowed=True,
            decision="ALLOW",
            reasons=[],
            org_id=org_id,
            store_or_region_id=store_or_region_id,
            customer_id=customer_id,
            exported_for_role=role,
            timeline=redacted_timeline,
            redacted_entities_count=total_redacted,
            pii_session_id=session_id,
            dossier_sha256=dossier_sha,
        )

    def verify_chain(self) -> HashChainVerification:
        """Verify SHA-256 hash-chain integrity across all archive audit events."""
        return self.audit_ledger.verify()
