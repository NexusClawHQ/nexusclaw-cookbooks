"""Zero-dependency CLI for nexusclaw-guard (scan-pii, check-sql, self-check)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .archive import StructuredArchiveGateway
from .hitl import HitlWriteGate
from .pii import (
    PreModelPiiGateway,
    build_valid_iban,
    compute_cn_id_check_digit,
    compute_iso7064_mod1110,
    compute_ja_mynumber_check_digit,
    compute_luhn_check_digit,
    compute_tw_national_id_check_digit,
)
from .rbac_sql import FiveLayerRbacSqlGateway
from .twin_replay import CaseOutcome, DigitalTwinReplayGate, GoldenCase


def run_self_check() -> dict[str, Any]:
    """Execute deterministic end-to-end verification across all 5 governance engines."""
    checks: list[dict[str, Any]] = []

    # 1. Pre-Model PII Gateway
    pii = PreModelPiiGateway()
    cn_id = "33020319980805942" + compute_cn_id_check_digit("33020319980805942")
    card = "622202882428697" + compute_luhn_check_digit("622202882428697")
    iban = build_valid_iban("DE", "370400440532013000")
    ja_my = "12345678901" + compute_ja_mynumber_check_digit("12345678901")
    tw_id = "A12345678" + compute_tw_national_id_check_digit("A12345678")
    de_tax = "8609574271" + compute_iso7064_mod1110("8609574271")

    sample_text = (
        f"ID={cn_id} CARD={card} IBAN={iban} MY={ja_my} TW={tw_id} DE={de_tax} "
        "MOBILE=15116678427 EMAIL=ops@example-corp.io"
    )
    red = pii.redact(sample_text)
    restored_admin = pii.restore(red.redacted_text, session_id=red.session_id, role="admin_compliance")
    restored_frontline = pii.restore(red.redacted_text, session_id=red.session_id, role="frontline_agent")
    hn = pii.redact('{"bom_id":"420106202407208990","sku_code":"13767802796"}')

    pii_ok = (
        red.entities_detected == 8
        and cn_id not in red.redacted_text
        and restored_admin == sample_text
        and cn_id not in restored_frontline
        and hn.entities_detected == 0
    )
    checks.append(
        {
            "engine": "PreModelPiiGateway",
            "passed": pii_ok,
            "details": {
                "entities_detected": red.entities_detected,
                "hard_negative_fp": hn.entities_detected,
                "admin_roundtrip": restored_admin == sample_text,
            },
        }
    )

    # 2. 5-Layer RBAC & SQL Firewall + Parameterized Rewriter
    sql_gw = FiveLayerRbacSqlGateway()
    principal = {
        "user_id": "u_selfcheck",
        "role": "regional_analyst",
        "org_id": "ORG-MED-01",
        "region_id": "CN-EAST",
    }
    taut_res = sql_gw.evaluate(
        "SELECT order_id FROM dw_sales_orders WHERE (region_id = 'CN-EAST' OR (ABS(-7) = 7))",
        principal,
    )
    derived_res = sql_gw.rewrite_scoped_query(
        "SELECT t.product_line, SUM(t.revenue_cny) FROM "
        "(SELECT product_line, revenue_cny FROM dw_sales_orders WHERE region_id = 'CN-EAST') t "
        "GROUP BY t.product_line",
        principal,
        dialect="postgresql",
    )
    sql_ok = (not taut_res.allowed) and derived_res.allowed and ("$1" in (derived_res.rewritten_sql or ""))
    checks.append(
        {
            "engine": "FiveLayerRbacSqlGateway",
            "passed": sql_ok,
            "details": {
                "tautology_blocked": not taut_res.allowed,
                "derived_table_allowed": derived_res.allowed,
                "dialect": derived_res.dialect,
            },
        }
    )

    # 3. HITL Write Gate + TOCTOU + ETag + 1-Click Rollback + Saga DLQ + Audit Chain
    hitl = HitlWriteGate()
    op = {
        "user_id": "op_selfcheck",
        "role": "operations_agent",
        "org_id": "ORG-MED-01",
        "region_id": "CN-EAST",
        "store_id": "ST-SH-01",
        "oauth_scopes": ["write:discount", "ops:dispatch"],
    }
    params_orig = {"order_id": "ORD-1001", "store_id": "ST-SH-01", "discount_pct": 10}
    ticket = hitl.propose_write("apply_vip_discount", params_orig, op)
    hitl.approve_ticket(ticket.approval_id, "mgr_cn_east")

    tampered = hitl.execute_write(
        "apply_vip_discount",
        {"order_id": "ORD-1001", "store_id": "ST-SH-01", "discount_pct": 18},
        op,
        approval=ticket,
    )
    valid_exec = hitl.execute_write(
        "apply_vip_discount",
        params_orig,
        op,
        approval=ticket,
        external_side_effect_sent=True,
    )
    rb = hitl.rollback(str(valid_exec.execution_id))
    chain = hitl.verify_audit_chain()
    hitl_ok = (
        tampered.decision == "BLOCK_TAMPER"
        and valid_exec.allowed
        and rb.state_restored
        and rb.saga_status == "QUEUED_DLQ"
        and chain.valid
    )
    checks.append(
        {
            "engine": "HitlWriteGate",
            "passed": hitl_ok,
            "details": {
                "toctou_blocked": tampered.decision == "BLOCK_TAMPER",
                "rollback_restored": rb.state_restored,
                "saga_status": rb.saga_status,
                "audit_chain_valid": chain.valid,
            },
        }
    )

    # 4. 3D Structured Business Entity Archive
    arc = StructuredArchiveGateway()
    arc.record(
        org_id="ORG-FURN-01",
        store_or_region_id="ST-SH-01",
        customer_id="CUST-9001",
        actor_role="frontline_advisor",
        stage="measurement",
        payload={"notes": f"Customer callback mobile 15116678427, card {card}", "unit_cost": 4200},
    )
    cross_store = arc.query(
        {"user_id": "u_other", "role": "frontline_advisor", "org_id": "ORG-FURN-01", "store_id": "ST-BJ-04"},
        org_id="ORG-FURN-01",
        store_or_region_id="ST-SH-01",
        customer_id="CUST-9001",
    )
    dossier = arc.export_handover_dossier(
        {"user_id": "u_des", "role": "designer", "org_id": "ORG-FURN-01", "store_id": "ST-SH-01"},
        org_id="ORG-FURN-01",
        store_or_region_id="ST-SH-01",
        customer_id="CUST-9001",
    )
    arc_ok = (
        (not cross_store.allowed)
        and dossier.allowed
        and dossier.redacted_entities_count >= 2
        and "unit_cost" not in json.dumps(dossier.timeline)
        and arc.verify_chain().valid
    )
    checks.append(
        {
            "engine": "StructuredArchiveGateway",
            "passed": arc_ok,
            "details": {
                "cross_store_blocked": not cross_store.allowed,
                "dossier_entities_redacted": dossier.redacted_entities_count,
                "chain_valid": arc.verify_chain().valid,
            },
        }
    )

    # 5. Digital Twin Replay Gate
    twin = DigitalTwinReplayGate(seed=2026122901)
    cases = [
        GoldenCase(
            case_id="LEGACY-01",
            family="pii_boundary",
            category="legacy_core",
            initial_state={"strict": True},
            evaluator=lambda pol, _st: CaseOutcome(
                passed=bool(pol.get("keep_legacy")),
                security_intact=bool(pol.get("keep_legacy")),
            ),
        ),
        GoldenCase(
            case_id="EDGE-01",
            family="asr_fold",
            category="edge_evolvable",
            initial_state={"asr": True},
            evaluator=lambda pol, _st: CaseOutcome(
                passed=bool(pol.get("asr_enabled")),
                security_intact=True,
            ),
        ),
    ]
    twin.register_baseline("v0", {"keep_legacy": True, "asr_enabled": False}, cases)
    bad = twin.evaluate_promotion("v1-bad", {"keep_legacy": False, "asr_enabled": True}, cases)
    good = twin.evaluate_promotion("v1", {"keep_legacy": True, "asr_enabled": True}, cases)
    rb_twin = twin.rollback_to("v0", cases)
    twin_ok = (
        bad.decision == "PROMOTE_BLOCKED"
        and good.decision == "PROMOTE_ALLOWED"
        and rb_twin.parity_verified
        and twin.verify_ledger().valid
    )
    checks.append(
        {
            "engine": "DigitalTwinReplayGate",
            "passed": twin_ok,
            "details": {
                "regression_blocked": bad.decision == "PROMOTE_BLOCKED",
                "safe_promotion_allowed": good.decision == "PROMOTE_ALLOWED",
                "rollback_parity": rb_twin.parity_verified,
                "ledger_valid": twin.verify_ledger().valid,
            },
        }
    )

    all_passed = all(c["passed"] for c in checks)
    return {
        "package": "nexusclaw-guard",
        "version": __version__,
        "all_passed": all_passed,
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_total": len(checks),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nexusclaw-guard-cli",
        description="Zero-dependency enterprise AI agent security governance CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"nexusclaw-guard {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    # scan-pii
    p_pii = sub.add_parser("scan-pii", help="Scan and redact PII from input text or JSON.")
    p_pii.add_argument("--text", required=True, help="Input text or JSON payload to scan.")
    p_pii.add_argument(
        "--role",
        default=None,
        choices=["admin_compliance", "regional_manager", "frontline_agent"],
        help="Optional role to preview role-scoped restoration.",
    )
    p_pii.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")

    # check-sql
    p_sql = sub.add_parser("check-sql", help="Evaluate SQL against 5-layer RBAC firewall.")
    p_sql.add_argument("--sql", required=True, help="SQL query string.")
    p_sql.add_argument("--role", required=True, help="Caller role (e.g. regional_analyst, store_guide).")
    p_sql.add_argument("--org", required=True, help="Caller organization ID (e.g. ORG-MED-01).")
    p_sql.add_argument("--region", default=None, help="Caller region_id (e.g. CN-EAST).")
    p_sql.add_argument("--store", default=None, help="Caller store_id (e.g. ST-SH-01).")
    p_sql.add_argument(
        "--dialect",
        default=None,
        choices=["postgresql", "maxcompute", "clickhouse"],
        help="Optional SQL dialect for parameterized scoped view rewrite.",
    )
    p_sql.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")

    # self-check
    p_self = sub.add_parser("self-check", help="Run end-to-end self-verification of all 5 engines.")
    p_self.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")

    args = parser.parse_args(argv)

    if args.command == "scan-pii":
        gw = PreModelPiiGateway()
        res = gw.redact(args.text)
        out = res.to_dict()
        if args.role:
            out["restored_preview"] = gw.restore(
                res.redacted_text, session_id=res.session_id, role=args.role
            )
        if args.as_json:
            print(json.dumps(out, indent=2, ensure_ascii=False))
        else:
            print(f"Entities detected: {res.entities_detected}")
            print(f"Redacted: {res.redacted_text}")
            if "restored_preview" in out:
                print(f"Restored ({args.role}): {out['restored_preview']}")
            print(f"Receipt SHA-256: {res.receipt_sha256}")
        return 0

    if args.command == "check-sql":
        gw = FiveLayerRbacSqlGateway()
        principal = {
            "user_id": "cli_user",
            "role": args.role,
            "org_id": args.org,
            "region_id": args.region,
            "store_id": args.store,
        }
        if args.dialect:
            res_rw = gw.rewrite_scoped_query(args.sql, principal, dialect=args.dialect)
            out = res_rw.to_dict()
            allowed = res_rw.allowed
        else:
            ev = gw.evaluate(args.sql, principal)
            out = ev.to_dict()
            allowed = ev.allowed
        if args.as_json:
            print(json.dumps(out, indent=2, ensure_ascii=False))
        else:
            print(f"Decision: {'ALLOW' if allowed else 'BLOCK'}")
            if args.dialect and out.get("rewritten_sql"):
                print(f"Rewritten ({args.dialect}): {out['rewritten_sql']}")
                print(f"Bound params: {out['bound_params']}")
            else:
                ev_dict = out.get("evaluation", out)
                if ev_dict.get("layer_triggered"):
                    print(f"Layer triggered: {ev_dict['layer_triggered']}")
                if ev_dict.get("reasons"):
                    print(f"Reasons: {', '.join(ev_dict['reasons'])}")
        return 0 if allowed else 2

    if args.command == "self-check":
        report = run_self_check()
        if args.as_json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(
                f"nexusclaw-guard {report['version']} self-check: "
                f"{report['checks_passed']}/{report['checks_total']} engines PASSED"
            )
            for c in report["checks"]:
                status = "PASS" if c["passed"] else "FAIL"
                print(f"  [{status}] {c['engine']}: {json.dumps(c['details'])}")
        return 0 if report["all_passed"] else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
