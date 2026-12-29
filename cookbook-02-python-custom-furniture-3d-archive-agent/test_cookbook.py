"""Automated verification tests for Cookbook 02 (Custom-Furniture 3D Archive Agent)."""

from __future__ import annotations

import json
import unittest

from app import REQUIRED_LIFECYCLE_STAGES, run_store_lifecycle_workflow


class TestCustomFurniture3dArchiveCookbook(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = run_store_lifecycle_workflow()

    def test_pre_model_pii_redacted_while_bom_and_sku_preserved(self) -> None:
        synth = self.result["synthetic_pii"]
        llm_prompt = self.result["captured_llm_prompt"]

        # Zero raw PII reaches the LLM
        self.assertNotIn(synth["cn_id"], llm_prompt)
        self.assertNotIn(synth["bank_card"], llm_prompt)
        self.assertNotIn("139-0571-8899", llm_prompt)
        self.assertIn("[PII_CN_ID_01]", llm_prompt)
        self.assertIn("[PII_BANK_CARD_01]", llm_prompt)
        self.assertIn("[PII_CN_PHONE_01]", llm_prompt)

        # Manufacturing BOM/SKU/pallet telemetry preserved intact in archived lead record
        lead_payload = self.result["records"]["lead"]["payload"]
        self.assertEqual(lead_payload["bom_code"], "BOM-6222021001123456")
        self.assertEqual(lead_payload["sku_code"], "CAB-OAK-2400-13905718899")
        self.assertEqual(lead_payload["pallet_no"], "PALLET-20261229004")
        # Sensitive install_address JSON key redacted
        self.assertEqual(lead_payload["install_address"], "[PII_ADDRESS_01]")

    def test_floorplan_and_vr_version_hash_lineage(self) -> None:
        lead = self.result["records"]["lead"]
        measure = self.result["records"]["measurement"]
        vr_v1 = self.result["records"]["vr_v1"]
        vr_v2 = self.result["records"]["vr_v2"]

        self.assertEqual(measure["parent_record_id"], lead["record_id"])
        self.assertEqual(vr_v1["parent_record_id"], measure["record_id"])
        self.assertEqual(vr_v1["version"], 1)
        self.assertEqual(vr_v2["version"], 2)
        self.assertEqual(vr_v2["prev_version_hash"], vr_v1["record_hash"])
        self.assertEqual(vr_v2["parent_record_id"], vr_v1["record_id"])

    def test_cross_store_and_cross_customer_access_blocked(self) -> None:
        blocks = self.result["security_blocks"]
        self.assertFalse(blocks["rival_store_query"]["allowed"])
        self.assertEqual(blocks["rival_store_query"]["decision"], "BLOCK")
        self.assertIn("CROSS_STORE_OR_REGION_DENIED:STORE-HZ-01", blocks["rival_store_query"]["reasons"])

        self.assertFalse(blocks["rival_store_dossier"]["allowed"])
        self.assertEqual(blocks["rival_store_dossier"]["decision"], "BLOCK")
        self.assertEqual(blocks["rival_store_write_error"], "CROSS_STORE_OR_REGION_WRITE_FORBIDDEN")

        self.assertFalse(blocks["cross_customer_query"]["allowed"])
        self.assertIn("CROSS_CUSTOMER_ACCESS_DENIED", blocks["cross_customer_query"]["reasons"])

    def test_after_sales_remote_video_triage_preserves_part_sku_and_redacts_phone(self) -> None:
        as_payload = self.result["records"]["after_sales"]["payload"]
        self.assertEqual(as_payload["replacement_sku"], "SKU-HINGE-SC45-9901")
        self.assertTrue(as_payload["resolved_remotely"])
        self.assertNotIn("139-0571-8899", as_payload["triage_summary"])
        self.assertIn("SKU-HINGE-SC45-9901", as_payload["triage_summary"])

    def test_completeness_audit_100_percent_and_zero_orphans(self) -> None:
        audit = self.result["completeness_audit"]
        self.assertEqual(audit["required_stages"], REQUIRED_LIFECYCLE_STAGES)
        self.assertEqual(audit["missing_stages"], [])
        self.assertEqual(audit["completeness_ratio"], 1.0)
        self.assertEqual(audit["orphaned_record_ids"], [])
        self.assertEqual(audit["total_records"], 7)
        self.assertTrue(audit["version_chain_valid"])
        self.assertTrue(audit["audit_chain_valid"])

    def test_handover_dossier_strips_restricted_fields_and_redacts_all_pii(self) -> None:
        synth = self.result["synthetic_pii"]
        customer_dossier = self.result["customer_dossier"]
        engineer_dossier = self.result["engineer_dossier"]

        self.assertTrue(customer_dossier["allowed"])
        self.assertEqual(len(customer_dossier["dossier_sha256"]), 64)
        self.assertEqual(len(customer_dossier["timeline"]), 7)

        raw_json = json.dumps(customer_dossier, sort_keys=True)
        for val in synth.values():
            self.assertNotIn(val, raw_json)

        # Commercial margin / cost fields must be stripped from customer dossier
        contract_entries = [
            item for item in customer_dossier["timeline"] if item["stage"] == "contract"
        ]
        self.assertEqual(len(contract_entries), 1)
        contract_payload = contract_entries[0]["payload"]
        self.assertEqual(contract_payload["contract_no"], "CTR-HZ-2026-9001")
        self.assertNotIn("unit_cost", contract_payload)
        self.assertNotIn("wholesale_margin", contract_payload)
        self.assertNotIn("vip_rebate_floor", contract_payload)

        # After-sales engineer sees only authorized technical stages (no contract/lead_intake)
        eng_stages = {item["stage"] for item in engineer_dossier["timeline"]}
        self.assertEqual(eng_stages, {"measurement", "installation", "after_sales"})
        self.assertNotIn("contract", eng_stages)

    def test_sha256_audit_chain_is_cryptographically_valid(self) -> None:
        chain = self.result["audit_chain"]
        self.assertTrue(chain["valid"])
        self.assertGreaterEqual(chain["entries_checked"], 12)
        self.assertEqual(len(chain["head_hash"]), 64)


if __name__ == "__main__":
    unittest.main()
