"""nexusclaw-guard: Zero-dependency deterministic enterprise AI agent governance SDK."""

from __future__ import annotations

from .archive import (
    ArchiveQueryResult,
    ArchiveRecord,
    CompletenessAuditReport,
    HandoverDossier,
    StructuredArchiveGateway,
)
from .hitl import (
    TIER_AUTO_ALLOW,
    TIER_HARD_DENY,
    TIER_HITL_REQUIRED,
    TIER_SOFT_AUDIT,
    ApprovalTicket,
    EnterpriseStateStore,
    HitlWriteGate,
    RollbackResult,
    ToolWritePolicy,
    WriteExecutionResult,
)
from .pii import (
    PiiFinding,
    PiiRedactionResult,
    PreModelPiiGateway,
    build_valid_iban,
    compute_cn_id_check_digit,
    compute_iso7064_mod1110,
    compute_ja_mynumber_check_digit,
    compute_luhn_check_digit,
    compute_tw_national_id_check_digit,
    is_valid_bank_card,
    is_valid_cn_id,
    is_valid_cn_mobile,
    is_valid_de_phone,
    is_valid_de_steuer_id,
    is_valid_de_ust_idnr,
    is_valid_iban,
    is_valid_ja_mobile,
    is_valid_ja_mynumber,
    is_valid_tw_mobile,
    is_valid_tw_national_id,
    is_valid_tw_ubn,
    is_valid_us_ssn,
    normalize_text,
)
from .rbac_sql import (
    DEFAULT_ROLE_POLICIES,
    FiveLayerRbacSqlGateway,
    RoleSqlPolicy,
    SqlEvaluationResult,
    SqlRewriteResult,
)
from .twin_replay import (
    CaseOutcome,
    DigitalTwinReplayGate,
    GoldenCase,
    PromotionDecision,
    ReplayEvaluation,
    TwinRollbackResult,
)

__version__ = "1.1.0"

__all__ = [
    "__version__",
    # Engine 1: Pre-Model PII Gateway
    "PreModelPiiGateway",
    "PiiFinding",
    "PiiRedactionResult",
    "normalize_text",
    "compute_cn_id_check_digit",
    "is_valid_cn_id",
    "compute_luhn_check_digit",
    "is_valid_bank_card",
    "is_valid_iban",
    "build_valid_iban",
    "compute_ja_mynumber_check_digit",
    "is_valid_ja_mynumber",
    "compute_tw_national_id_check_digit",
    "is_valid_tw_national_id",
    "is_valid_tw_ubn",
    "compute_iso7064_mod1110",
    "is_valid_de_steuer_id",
    "is_valid_de_ust_idnr",
    "is_valid_us_ssn",
    "is_valid_cn_mobile",
    "is_valid_ja_mobile",
    "is_valid_tw_mobile",
    "is_valid_de_phone",
    # Engine 2: 5-Layer RBAC & SQL Firewall
    "FiveLayerRbacSqlGateway",
    "RoleSqlPolicy",
    "DEFAULT_ROLE_POLICIES",
    "SqlEvaluationResult",
    "SqlRewriteResult",
    # Engine 3: HITL Write Gate + Rollback + Saga DLQ
    "HitlWriteGate",
    "EnterpriseStateStore",
    "ToolWritePolicy",
    "ApprovalTicket",
    "WriteExecutionResult",
    "RollbackResult",
    "TIER_AUTO_ALLOW",
    "TIER_SOFT_AUDIT",
    "TIER_HITL_REQUIRED",
    "TIER_HARD_DENY",
    # Engine 4: 3D Structured Archive Gateway
    "StructuredArchiveGateway",
    "ArchiveRecord",
    "ArchiveQueryResult",
    "CompletenessAuditReport",
    "HandoverDossier",
    # Engine 5: Digital Twin Replay Gate
    "DigitalTwinReplayGate",
    "GoldenCase",
    "CaseOutcome",
    "ReplayEvaluation",
    "PromotionDecision",
    "TwinRollbackResult",
]
