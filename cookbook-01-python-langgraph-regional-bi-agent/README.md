# Cookbook 01: Python LangGraph Regional Sales BI Agent (5-Layer RBAC SQL Firewall)

## Applicability Boundary

- **When NOT to use this starter**: For 1-2 week proof-of-concept prototypes, personal analytics scripts, or single-tenant CSV notebooks, lightweight workflow builders such as Dify, Coze, or n8n require far less engineering setup.
- **When to use this starter**: For production multi-region enterprise BI agents (for example, a medical device manufacturer running regional distributor analytics) where an LLM generates SQL over a shared data warehouse and every query must enforce fail-closed organization, table, column, record-scope, and action boundaries.

## What This Cookbook Demonstrates

This zero-dependency, offline-runnable cookbook wires `nexusclaw-guard` (`FiveLayerRbacSqlGateway`, `PreModelPiiGateway`, and `LangGraphGovernanceNode`) into a LangGraph `StateGraph`-compatible agent backed by a live in-memory Python `sqlite3` multi-region data warehouse:

1. **Multi-Region SQLite Data Warehouse + Scoped Views**: Seeds `dw_sales_orders`, `dw_regional_revenue`, and `dim_product_catalog` across 3 regions (`REGION-EAST`, `REGION-SOUTH`, `REGION-NORTH`) and 2 organizations (`ORG-MED-01`, `ORG-MED-02`), along with regional scoped views.
2. **Pre-Model PII Redaction**: Strips caller contact phone numbers and identifiers from incoming analyst prompts before they enter the NL-to-SQL planner.
3. **5-Layer Fail-Closed SQL Firewall + Parameterized Scoped CTE Rewriting**:
   - Allows valid regional aggregations and scoped CTE queries (`WITH ...`) rewritten into named-parameter CTEs (`:org_id`, `:region_id`) executed directly on `sqlite3`.
   - Blocks scalar AST tautology SQL injection (`OR (ABS(-7)=7)`) at **Layer 4 (`record`)**.
   - Blocks restricted commercial margin/rebate exfiltration (`distributor_rebate_cost`, `unit_cost`, `wholesale_margin`) at **Layer 3 (`field`)**.
   - Blocks cross-region literals (`region_id = 'REGION-SOUTH'`), wildcard projections (`SELECT *`), `UNION SELECT`, and privilege override parameters (`override_region`).
4. **Commercial Insight Synthesis**: Produces grounded regional revenue, unit volume, top product-line mix, and quota attainment summaries from real SQLite query results.

## Prerequisites

- Python 3.10+ (tested on Python 3.14.7)
- Zero external third-party packages (`sqlite3` and `unittest` from Python stdlib + local `nexusclaw_guard` SDK)

## Quickstart (Offline, Under 30 Seconds)

```bash
cp .env.example .env
python3 app.py
python3 -m unittest discover -s . -p "test_*.py" -v
```

## Project Layout

| File | Purpose |
| :--- | :--- |
| `app.py` | End-to-end LangGraph-compatible regional BI agent with SQLite DW and `LangGraphGovernanceNode` |
| `test_cookbook.py` | Automated `unittest` suite verifying SQLite scoping, tautology blocks, restricted fields, and PII governance |
| `pyproject.toml` | Zero-dependency PEP 621 project metadata |
| `.env.example` | Configuration template for org, region, and optional external LLM endpoint |

## License

Apache License 2.0.
