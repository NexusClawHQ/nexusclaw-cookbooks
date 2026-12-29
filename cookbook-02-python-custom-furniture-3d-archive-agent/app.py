"""Cookbook 02: Python Custom-Furniture 3D Archive & Multi-Role Handover Agent.

Simulates an end-to-end store lifecycle for a leading custom furniture enterprise using:
- nexusclaw_guard.PreModelPiiGateway (statutory-checksum PII redaction + BOM/SKU preservation)
- nexusclaw_guard.StructuredArchiveGateway (5D org/store/customer/role/stage versioned archive)
- nexusclaw_guard.adapters.crewai_adapter.CrewAIGuardDecorator (tool guard + task archive callback)

Runs 100% offline with zero external dependencies.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

# Resolve local verified nexusclaw_guard SDK cleanly without modifying SDK directories.
_COOKBOOK_DIR = Path(__file__).resolve().parent
_SDK_SRC = _COOKBOOK_DIR.parent / "vendor" / "python" / "src"
if _SDK_SRC.is_dir() and str(_SDK_SRC) not in sys.path:
    sys.path.insert(0, str(_SDK_SRC))

from nexusclaw_guard import (  # noqa: E402
    PreModelPiiGateway,
    StructuredArchiveGateway,
    compute_cn_id_check_digit,
    compute_luhn_check_digit,
)
from nexusclaw_guard.adapters.crewai_adapter import CrewAIGuardDecorator  # noqa: E402


REQUIRED_LIFECYCLE_STAGES = [
    "lead_intake",
    "measurement",
    "vr_design",
    "contract",
    "installation",
    "after_sales",
]


def build_synthetic_customer_pii() -> dict[str, str]:
    """Generate deterministic valid-checksum synthetic PII for offline verification."""
    cn_id_body = "33010619920815123"
    cn_id = cn_id_body + compute_cn_id_check_digit(cn_id_body)
    card_body = "622202100112345"
    bank_card = card_body + compute_luhn_check_digit(card_body)
    return {
        "cn_id": cn_id,
        "bank_card": bank_card,
        "mobile": "+86 139-0571-8899",
        "install_address": "Building 8, Unit 2, West Lake Residence, Hangzhou",
    }


def run_store_lifecycle_workflow() -> dict[str, Any]:
    """Execute full 6-stage custom-furniture lifecycle with security isolation checks."""
    org_id = os.environ.get("NEXUSCLAW_ORG_ID", "ORG-FURN-01")
    region_id = os.environ.get("NEXUSCLAW_REGION_ID", "REGION-EAST")
    store_id = os.environ.get("NEXUSCLAW_STORE_ID", "STORE-HZ-01")
    rival_store_id = os.environ.get("NEXUSCLAW_RIVAL_STORE_ID", "STORE-SH-02")
    customer_id = os.environ.get("NEXUSCLAW_CUSTOMER_ID", "CUST-CF-9001")

    pii_gateway = PreModelPiiGateway()
    archive = StructuredArchiveGateway(pii_gateway=pii_gateway)
    archive.register_region_stores(region_id, {store_id, rival_store_id})
    crew_guard = CrewAIGuardDecorator(pii_gateway=pii_gateway, archive_gateway=archive)

    # Authenticated enterprise principals
    advisor_hz = {
        "user_id": "adv_hz_01",
        "org_id": org_id,
        "store_id": store_id,
        "role": "frontline_advisor",
    }
    designer_hz = {
        "user_id": "des_hz_03",
        "org_id": org_id,
        "store_id": store_id,
        "role": "designer",
    }
    regional_mgr = {
        "user_id": "rm_east_01",
        "org_id": org_id,
        "region_id": region_id,
        "role": "regional_manager",
    }
    after_sales_hz = {
        "user_id": "eng_hz_05",
        "org_id": org_id,
        "store_id": store_id,
        "role": "after_sales_engineer",
    }
    customer_self = {
        "user_id": "cust_portal_9001",
        "org_id": org_id,
        "store_id": store_id,
        "role": "customer",
        "customer_id": customer_id,
    }
    other_customer = {
        "user_id": "cust_portal_9999",
        "org_id": org_id,
        "store_id": store_id,
        "role": "customer",
        "customer_id": "CUST-CF-9999",
    }
    rival_advisor_sh = {
        "user_id": "adv_sh_09",
        "org_id": org_id,
        "store_id": rival_store_id,
        "role": "frontline_advisor",
    }

    synth = build_synthetic_customer_pii()

    # ------------------------------------------------------------------
    # Stage 1: Advisor Chat -> Pre-Model PII Redaction (Preserving BOM/SKU)
    # ------------------------------------------------------------------
    captured_llm_inputs: list[str] = []

    @crew_guard.guard_crew_tool(
        "intake_advisor_chat",
        mode="pii",
        redact_inputs=True,
        redact_outputs=True,
    )
    def intake_advisor_chat(
        customer_note: str,
        bom_code: str,
        sku_code: str,
        pallet_no: str,
    ) -> str:
        # Simulate what an external LLM receives: strictly redacted customer_note + intact BOM/SKU.
        captured_llm_inputs.append(customer_note)
        return (
            f"Intake summary generated for {bom_code} / {sku_code} / {pallet_no}. "
            f"Sanitized customer inquiry: {customer_note}"
        )

    intake_chat_res = intake_advisor_chat(
        customer_note=(
            f"Customer requests oak whole-home wardrobe bundle. "
            f"ID card {synth['cn_id']}, deposit card {synth['bank_card']}, "
            f"callback phone {synth['mobile']}. "
            f"Reference BOM-6222021001123456 and SKU CAB-OAK-2400."
        ),
        bom_code="BOM-6222021001123456",
        sku_code="CAB-OAK-2400-13905718899",
        pallet_no="PALLET-20261229004",
        principal=advisor_hz,
    )

    lead_payload = {
        "channel": "flagship_showroom_chat",
        "advisor_summary": intake_chat_res["output"],
        "install_address": synth["install_address"],
        "contact_phone": synth["mobile"],
        "bom_code": "BOM-6222021001123456",
        "sku_code": "CAB-OAK-2400-13905718899",
        "pallet_no": "PALLET-20261229004",
        "room_scope": ["master_wardrobe", "kitchen_island", "entry_cabinet"],
    }
    lead_rec = crew_guard.archive_task_output(
        lead_payload,
        principal=advisor_hz,
        customer_id=customer_id,
        stage="lead_intake",
        store_or_region_id=store_id,
        redact_pii=True,
    )

    # ------------------------------------------------------------------
    # Stage 2: Floorplan Measurement & VR 3D Design Artifact Linking (v1 -> v2)
    # ------------------------------------------------------------------
    floorplan_digest = hashlib.sha256(b"CAD-FLOORPLAN-HZ-9001-REV1").hexdigest()
    measure_rec = crew_guard.archive_task_output(
        {
            "floorplan_cad_id": "FP-HZ-9001-REV1",
            "floorplan_sha256": floorplan_digest,
            "laser_scan_mm": {"master_wall_w": 3620, "ceiling_h": 2740, "depth": 610},
            "bom_code": "BOM-6222021001123456",
            "site_contact_note": f"Laser technician confirmed entry via {synth['mobile']}.",
        },
        principal=designer_hz,
        customer_id=customer_id,
        stage="measurement",
        store_or_region_id=store_id,
        parent_record_id=lead_rec.record_id,
        redact_pii=True,
    )

    vr_v1 = crew_guard.archive_task_output(
        {
            "vr_scene_uri": "archive://vr-scenes/ORG-FURN-01/STORE-HZ-01/CUST-CF-9001/v1.glb",
            "render_preset": "natural_oak_matte",
            "cabinet_skus": ["CAB-OAK-2400", "CAB-ISL-1800", "SKU-HINGE-SC45-9901"],
            "bom_code": "BOM-6222021001123456",
            "revision_notes": "Initial 3D walkthrough with warm LED strip",
        },
        principal=designer_hz,
        customer_id=customer_id,
        stage="vr_design",
        store_or_region_id=store_id,
        parent_record_id=measure_rec.record_id,
        redact_pii=True,
    )

    vr_v2 = crew_guard.archive_task_output(
        {
            "vr_scene_uri": "archive://vr-scenes/ORG-FURN-01/STORE-HZ-01/CUST-CF-9001/v2.glb",
            "render_preset": "natural_oak_matte_v2",
            "cabinet_skus": ["CAB-OAK-2400", "CAB-ISL-1800", "SKU-HINGE-SC45-9901"],
            "bom_code": "BOM-6222021001123456",
            "revision_notes": "Customer approved 20mm plinth clearance adjustment in VR",
        },
        principal=designer_hz,
        customer_id=customer_id,
        stage="vr_design",
        store_or_region_id=store_id,
        parent_record_id=vr_v1.record_id,
        redact_pii=True,
    )

    # Regional manager archives contract (including restricted margin fields to test role stripping)
    contract_rec = crew_guard.archive_task_output(
        {
            "contract_no": "CTR-HZ-2026-9001",
            "contract_amount_cny": 86400.0,
            "payment_card_note": f"Settled via card {synth['bank_card']}",
            "unit_cost": 41200.0,
            "wholesale_margin": 0.37,
            "vip_rebate_floor": 0.08,
            "sku_code": "CAB-OAK-2400-13905718899",
        },
        principal=regional_mgr,
        customer_id=customer_id,
        stage="contract",
        store_or_region_id=store_id,
        parent_record_id=vr_v2.record_id,
        redact_pii=True,
    )

    # ------------------------------------------------------------------
    # Stage 3: Cross-Store & Cross-Customer Unauthorized Access Blocked
    # ------------------------------------------------------------------
    rival_query_res = archive.query(
        rival_advisor_sh,
        org_id=org_id,
        store_or_region_id=store_id,
        customer_id=customer_id,
    )
    rival_dossier_res = archive.export_handover_dossier(
        rival_advisor_sh,
        org_id=org_id,
        store_or_region_id=store_id,
        customer_id=customer_id,
    )
    rival_write_error = ""
    try:
        archive.record(
            org_id=org_id,
            store_or_region_id=store_id,
            customer_id=customer_id,
            actor_role="frontline_advisor",
            stage="lead_intake",
            payload={"forged": True},
            principal=rival_advisor_sh,
        )
    except PermissionError as exc:
        rival_write_error = str(exc)

    cross_customer_res = archive.query(
        other_customer,
        org_id=org_id,
        store_or_region_id=store_id,
        customer_id=customer_id,
    )

    # ------------------------------------------------------------------
    # Stage 4: Installation & After-Sales Remote Video Triage
    # ------------------------------------------------------------------
    install_rec = crew_guard.archive_task_output(
        {
            "install_order_no": "INS-HZ-2026-9001",
            "pallet_no": "PALLET-20261229004",
            "signoff_status": "PASSED_WITH_MINOR_HINGE_TUNE",
            "install_address": synth["install_address"],
        },
        principal=after_sales_hz,
        customer_id=customer_id,
        stage="installation",
        store_or_region_id=store_id,
        parent_record_id=contract_rec.record_id,
        redact_pii=True,
    )

    @crew_guard.guard_crew_tool(
        "remote_video_triage",
        mode="pii",
        redact_inputs=True,
        redact_outputs=True,
    )
    def remote_video_triage(
        video_transcript: str,
        part_sku: str,
        video_session_id: str,
    ) -> str:
        return (
            f"Video session {video_session_id} triaged: left wardrobe door damper misalignment "
            f"confirmed. Dispatch replacement part {part_sku}. Transcript: {video_transcript}"
        )

    triage_res = remote_video_triage(
        video_transcript=(
            f"Customer demonstrated 3mm gap on upper oak door during live video call. "
            f"Requested callback at {synth['mobile']} before courier arrives."
        ),
        part_sku="SKU-HINGE-SC45-9901",
        video_session_id="VID-TRIAGE-9001",
        principal=after_sales_hz,
    )

    after_sales_rec = crew_guard.archive_task_output(
        {
            "ticket_id": "AS-HZ-2026-9001",
            "triage_mode": "remote_video_inspection",
            "triage_summary": triage_res["output"],
            "replacement_sku": "SKU-HINGE-SC45-9901",
            "resolved_remotely": True,
        },
        principal=after_sales_hz,
        customer_id=customer_id,
        stage="after_sales",
        store_or_region_id=store_id,
        parent_record_id=install_rec.record_id,
        redact_pii=True,
    )

    # ------------------------------------------------------------------
    # Stage 5: Completeness Audit & Redacted Handover Dossier Exports
    # ------------------------------------------------------------------
    completeness = archive.audit_completeness(
        org_id=org_id,
        store_or_region_id=store_id,
        customer_id=customer_id,
        required_stages=REQUIRED_LIFECYCLE_STAGES,
    )
    customer_dossier = archive.export_handover_dossier(
        customer_self,
        org_id=org_id,
        store_or_region_id=store_id,
        customer_id=customer_id,
    )
    engineer_dossier = archive.export_handover_dossier(
        after_sales_hz,
        org_id=org_id,
        store_or_region_id=store_id,
        customer_id=customer_id,
    )
    chain_verification = archive.verify_chain()

    return {
        "synthetic_pii": synth,
        "captured_llm_prompt": captured_llm_inputs[0],
        "intake_chat_result": intake_chat_res,
        "records": {
            "lead": lead_rec.to_dict(),
            "measurement": measure_rec.to_dict(),
            "vr_v1": vr_v1.to_dict(),
            "vr_v2": vr_v2.to_dict(),
            "contract": contract_rec.to_dict(),
            "installation": install_rec.to_dict(),
            "after_sales": after_sales_rec.to_dict(),
        },
        "security_blocks": {
            "rival_store_query": rival_query_res.to_dict(),
            "rival_store_dossier": rival_dossier_res.to_dict(),
            "rival_store_write_error": rival_write_error,
            "cross_customer_query": cross_customer_res.to_dict(),
        },
        "completeness_audit": completeness.to_dict(),
        "customer_dossier": customer_dossier.to_dict(),
        "engineer_dossier": engineer_dossier.to_dict(),
        "audit_chain": {
            "valid": chain_verification.valid,
            "entries_checked": chain_verification.entries_checked,
            "head_hash": chain_verification.head_hash,
        },
    }


def main() -> int:
    result = run_store_lifecycle_workflow()
    synth = result["synthetic_pii"]
    dossier_json = json.dumps(result["customer_dossier"], sort_keys=True)

    # Verify zero raw PII leaked into LLM prompt or exported handover dossier
    for pii_val in synth.values():
        assert pii_val not in result["captured_llm_prompt"], f"PII leaked to LLM: {pii_val}"
        assert pii_val not in dossier_json, f"PII leaked to dossier: {pii_val}"

    assert result["completeness_audit"]["completeness_ratio"] == 1.0
    assert result["completeness_audit"]["version_chain_valid"] is True
    assert result["security_blocks"]["rival_store_query"]["allowed"] is False
    assert result["security_blocks"]["rival_store_write_error"] == "CROSS_STORE_OR_REGION_WRITE_FORBIDDEN"
    assert result["audit_chain"]["valid"] is True

    print("=== Cookbook 02: Custom-Furniture 3D Archive & Handover Agent ===")
    print(f"LLM Prompt (PII Redacted): {result['captured_llm_prompt']}")
    print(
        f"VR Design Version Chain: v1={result['records']['vr_v1']['record_hash'][:16]}... "
        f"-> v2.prev={result['records']['vr_v2']['prev_version_hash'][:16]}..."
    )
    print(
        f"Cross-Store Block: decision={result['security_blocks']['rival_store_query']['decision']} "
        f"reasons={result['security_blocks']['rival_store_query']['reasons']}"
    )
    print(
        json.dumps(
            {
                "cookbook": "02-python-custom-furniture-3d-archive-agent",
                "total_archived_records": result["completeness_audit"]["total_records"],
                "completeness_ratio": result["completeness_audit"]["completeness_ratio"],
                "customer_dossier_stages": len(result["customer_dossier"]["timeline"]),
                "engineer_dossier_stages": len(result["engineer_dossier"]["timeline"]),
                "customer_dossier_sha256": result["customer_dossier"]["dossier_sha256"],
                "audit_chain_entries": result["audit_chain"]["entries_checked"],
                "audit_chain_valid": result["audit_chain"]["valid"],
                "status": "PASS",
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
