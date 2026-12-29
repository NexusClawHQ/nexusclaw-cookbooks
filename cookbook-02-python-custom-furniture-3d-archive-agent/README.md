# Cookbook 02: Python Custom-Furniture 3D Archive & Multi-Role Lifecycle Agent

## Applicability Boundary

- **When NOT to use this starter**: For 1-2 week proof-of-concept chatbots, single-person design notebooks, or stateless FAQ bots, lightweight tools such as Dify, Coze, or n8n are faster to stand up.
- **When to use this starter**: For multi-store retail and manufacturing workflows (such as a leading custom furniture enterprise coordinating store advisors, designers, regional managers, installers, and after-sales engineers over 6-to-12-week customer lifecycles) where PII must be redacted pre-model without breaking BOM/SKU codes and every handover artifact must be isolated by store, role, and stage.

## What This Cookbook Demonstrates

This zero-dependency, offline-runnable cookbook integrates `PreModelPiiGateway`, `StructuredArchiveGateway`, and `CrewAIGuardDecorator` from `nexusclaw-guard`:

1. **Advisor Chat with Pre-Model PII Redaction (Preserving BOM/SKU)**:
   - Wraps customer intake via `@crew_guard.guard_crew_tool("intake_advisor_chat", mode="pii")`.
   - Redacts statutory-checksum PII (GB 11643-1999 national ID, Luhn bank card, mobile phone, installation address) into deterministic vault tokens (`[PII_CN_ID_01]`, `[PII_BANK_CARD_01]`, etc.) while keeping manufacturing `bom_code`, `sku_code`, and `pallet_no` 100% intact.
2. **Floorplan Measurement & VR 3D Design Artifact Linking**:
   - Archives `measurement` (CAD floorplan SHA-256 + room dimensions) and `vr_design` (3D VR rendering scene v1 and v2) with immutable version hash chaining (`prev_version_hash`) and `parent_record_id` lineage.
3. **Cross-Store & Cross-Customer Isolation (Default-Deny)**:
   - Blocks rival store (`STORE-SH-02`) queries, handover exports, and write attempts against `STORE-HZ-01` customer archives.
   - Blocks cross-customer reads (`CUST-CF-9999` attempting to inspect `CUST-CF-9001`).
4. **Installation & After-Sales Remote Video Triage**:
   - Guards an after-sales remote video inspection tool call, redacting spoken/typed callback contact details while preserving replacement hinge SKU codes, and appends `installation` and `after_sales` records.
5. **Completeness Audit & Redacted Handover Dossier Export**:
   - Audits all 6 lifecycle stages (`lead_intake`, `measurement`, `vr_design`, `contract`, `installation`, `after_sales`) for 100% stage completeness, zero orphaned records, valid version hash chains, and valid SHA-256 audit ledger.
   - Exports role-filtered, restricted-field-stripped (`unit_cost`, `wholesale_margin`, `vip_rebate_floor` removed), PII-redacted handover dossiers sealed with SHA-256.

## Prerequisites

- Python 3.10+ (tested on Python 3.14.7)
- Zero external third-party packages

## Quickstart (Offline, Under 30 Seconds)

```bash
cp .env.example .env
python3 app.py
python3 -m unittest discover -s . -p "test_*.py" -v
```

## Project Layout

| File | Purpose |
| :--- | :--- |
| `app.py` | End-to-end 6-stage custom-furniture store lifecycle simulation with CrewAI guard decorators and 3D Archive |
| `test_cookbook.py` | Automated `unittest` suite verifying PII redaction, BOM/SKU preservation, cross-store blocking, and dossier export |
| `pyproject.toml` | Zero-dependency PEP 621 project metadata |
| `.env.example` | Configuration template for org, store, region, and customer identifiers |

## License

Apache License 2.0.
