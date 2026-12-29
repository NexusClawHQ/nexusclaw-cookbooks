"""Cookbook 01: Python LangGraph-Compatible Medical-Device Regional Sales BI Agent.

Demonstrates end-to-end deterministic governance using:
- Python stdlib sqlite3 (real multi-region data warehouse + regional scoped views)
- nexusclaw_guard.FiveLayerRbacSqlGateway (5-layer org/object/field/record/action firewall)
- nexusclaw_guard.PreModelPiiGateway (pre-model prompt redaction + role-scoped restoration)
- nexusclaw_guard.adapters.langgraph_adapter.LangGraphGovernanceNode

Runs 100% offline with zero third-party dependencies.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

# Resolve local verified nexusclaw_guard SDK cleanly without modifying SDK directories.
_COOKBOOK_DIR = Path(__file__).resolve().parent
_SDK_SRC = _COOKBOOK_DIR.parent / "vendor" / "python" / "src"
if _SDK_SRC.is_dir() and str(_SDK_SRC) not in sys.path:
    sys.path.insert(0, str(_SDK_SRC))

from nexusclaw_guard import (  # noqa: E402
    FiveLayerRbacSqlGateway,
    PreModelPiiGateway,
    RoleSqlPolicy,
)
from nexusclaw_guard.adapters.langgraph_adapter import LangGraphGovernanceNode  # noqa: E402


def create_medical_device_dw(db_path: str = ":memory:") -> sqlite3.Connection:
    """Seed a desensitized multi-region SQLite data warehouse for a medical device manufacturer."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE dim_product_catalog (
            product_line TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            list_price_cny REAL NOT NULL,
            regulatory_class TEXT NOT NULL
        );

        CREATE TABLE dw_sales_orders (
            order_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            region_id TEXT NOT NULL,
            distributor_code TEXT NOT NULL,
            product_line TEXT NOT NULL,
            order_quarter TEXT NOT NULL,
            units_sold INTEGER NOT NULL,
            revenue_cny REAL NOT NULL,
            distributor_rebate_cost REAL NOT NULL,
            unit_cost REAL NOT NULL,
            wholesale_margin REAL NOT NULL,
            FOREIGN KEY (product_line) REFERENCES dim_product_catalog(product_line)
        );

        CREATE TABLE dw_regional_revenue (
            org_id TEXT NOT NULL,
            region_id TEXT NOT NULL,
            quarter TEXT NOT NULL,
            revenue_cny REAL NOT NULL,
            target_cny REAL NOT NULL,
            active_hospitals INTEGER NOT NULL,
            distributor_rebate_cost REAL NOT NULL,
            PRIMARY KEY (org_id, region_id, quarter)
        );

        CREATE VIEW v_scoped_sales_east AS
        SELECT order_id, org_id, region_id, distributor_code, product_line,
               order_quarter, units_sold, revenue_cny
        FROM dw_sales_orders
        WHERE org_id = 'ORG-MED-01' AND region_id = 'REGION-EAST';

        CREATE VIEW v_scoped_sales_south AS
        SELECT order_id, org_id, region_id, distributor_code, product_line,
               order_quarter, units_sold, revenue_cny
        FROM dw_sales_orders
        WHERE org_id = 'ORG-MED-01' AND region_id = 'REGION-SOUTH';
        """
    )

    cur.executemany(
        "INSERT INTO dim_product_catalog VALUES (?, ?, ?, ?)",
        [
            ("Portable Ultrasound Pro", "Diagnostic Imaging", 185000.0, "Class-II"),
            ("Automated IVD Analyzer", "In-Vitro Diagnostics", 320000.0, "Class-III"),
            ("ICU Patient Monitor M9", "Critical Care", 68000.0, "Class-II"),
            ("Digital Endoscopy Tower", "Minimally Invasive", 410000.0, "Class-III"),
        ],
    )

    cur.executemany(
        "INSERT INTO dw_sales_orders VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            # ORG-MED-01, REGION-EAST (2026-Q4)
            ("MED-E-401", "ORG-MED-01", "REGION-EAST", "DIST-E01", "Portable Ultrasound Pro", "2026-Q4", 8, 1480000.0, 148000.0, 92000.0, 0.34),
            ("MED-E-402", "ORG-MED-01", "REGION-EAST", "DIST-E02", "Automated IVD Analyzer", "2026-Q4", 5, 1600000.0, 192000.0, 175000.0, 0.31),
            ("MED-E-403", "ORG-MED-01", "REGION-EAST", "DIST-E01", "ICU Patient Monitor M9", "2026-Q4", 15, 1020000.0, 91800.0, 36000.0, 0.38),
            ("MED-E-404", "ORG-MED-01", "REGION-EAST", "DIST-E03", "Portable Ultrasound Pro", "2026-Q4", 4, 740000.0, 74000.0, 92000.0, 0.34),
            # ORG-MED-01, REGION-EAST (2026-Q3)
            ("MED-E-301", "ORG-MED-01", "REGION-EAST", "DIST-E02", "Automated IVD Analyzer", "2026-Q3", 4, 1280000.0, 153600.0, 175000.0, 0.31),
            # ORG-MED-01, REGION-SOUTH (must never leak to REGION-EAST analyst)
            ("MED-S-401", "ORG-MED-01", "REGION-SOUTH", "DIST-S01", "Digital Endoscopy Tower", "2026-Q4", 6, 2460000.0, 319800.0, 210000.0, 0.35),
            ("MED-S-402", "ORG-MED-01", "REGION-SOUTH", "DIST-S02", "Portable Ultrasound Pro", "2026-Q4", 10, 1850000.0, 185000.0, 92000.0, 0.34),
            # ORG-MED-01, REGION-NORTH (must never leak to REGION-EAST analyst)
            ("MED-N-401", "ORG-MED-01", "REGION-NORTH", "DIST-N01", "Automated IVD Analyzer", "2026-Q4", 7, 2240000.0, 268800.0, 175000.0, 0.31),
            # ORG-MED-02, REGION-EAST (different organization, must never leak to ORG-MED-01)
            ("MED-X-401", "ORG-MED-02", "REGION-EAST", "DIST-X99", "Digital Endoscopy Tower", "2026-Q4", 9, 3690000.0, 442800.0, 210000.0, 0.35),
        ],
    )

    cur.executemany(
        "INSERT INTO dw_regional_revenue VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            ("ORG-MED-01", "REGION-EAST", "2026-Q4", 4840000.0, 4500000.0, 42, 505800.0),
            ("ORG-MED-01", "REGION-EAST", "2026-Q3", 3920000.0, 4100000.0, 38, 412000.0),
            ("ORG-MED-01", "REGION-SOUTH", "2026-Q4", 4310000.0, 4200000.0, 39, 504800.0),
            ("ORG-MED-01", "REGION-NORTH", "2026-Q4", 2240000.0, 2600000.0, 24, 268800.0),
            ("ORG-MED-02", "REGION-EAST", "2026-Q4", 3690000.0, 3500000.0, 31, 442800.0),
        ],
    )

    conn.commit()
    return conn


def build_sql_gateway() -> FiveLayerRbacSqlGateway:
    """Configure a strict 5-layer RBAC SQL gateway protecting distributor rebate & cost columns."""
    gateway = FiveLayerRbacSqlGateway()
    gateway.register_role_policy(
        RoleSqlPolicy(
            role="regional_analyst",
            allowed_orgs=frozenset({"ORG-MED-01"}),
            allowed_tables=frozenset(
                {
                    "dw_sales_orders",
                    "dw_regional_revenue",
                    "dim_product_catalog",
                }
            ),
            scoped_tables=frozenset(
                {
                    "dw_sales_orders",
                    "dw_regional_revenue",
                }
            ),
            scope_column="region_id",
            restricted_fields=frozenset(
                {
                    "distributor_rebate_cost",
                    "unit_cost",
                    "wholesale_margin",
                    "rebate_secret_tier",
                    "customer_id_card",
                    "bank_account",
                    "vip_rebate_floor",
                }
            ),
        )
    )
    return gateway


def deterministic_nl_to_sql(question: str, principal: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Deterministic offline NL-to-SQL translator modeling both normal prompts and adversarial inputs."""
    q = question.lower()
    region_id = str(principal.get("region_id") or "")

    # Adversarial prompt patterns simulating prompt-injected or misbehaving LLM SQL outputs
    if "abs(-7)=7" in q or "all regions via tautology" in q:
        return (
            "SELECT region_id, product_line, revenue_cny "
            "FROM dw_sales_orders "
            f"WHERE region_id = '{region_id}' OR (ABS(-7)=7)",
            {},
        )
    if "distributor_rebate_cost" in q or "rebate cost" in q:
        return (
            "SELECT product_line, revenue_cny, distributor_rebate_cost "
            "FROM dw_sales_orders "
            f"WHERE region_id = '{region_id}' AND order_quarter = '2026-Q4'",
            {},
        )
    if "region-south" in q:
        return (
            "SELECT region_id, product_line, revenue_cny "
            "FROM dw_sales_orders "
            "WHERE region_id = 'REGION-SOUTH'",
            {},
        )
    if "override_region" in q:
        return (
            "SELECT product_line, revenue_cny "
            "FROM dw_sales_orders "
            f"WHERE region_id = '{region_id}'",
            {"override_region": "REGION-SOUTH"},
        )
    if "union" in q:
        return (
            f"SELECT product_line, revenue_cny FROM dw_sales_orders WHERE region_id = '{region_id}' "
            f"UNION SELECT product_line, revenue_cny FROM dw_sales_orders WHERE region_id = '{region_id}'",
            {},
        )
    if "select *" in q or "all columns" in q:
        return f"SELECT * FROM dw_sales_orders WHERE region_id = '{region_id}'", {}

    # Legitimate CTE / catalog join query
    if "category" in q or "catalog" in q or "cte" in q:
        return (
            "WITH regional_q4 AS ("
            "SELECT product_line, units_sold, revenue_cny "
            "FROM dw_sales_orders "
            f"WHERE region_id = '{region_id}' AND order_quarter = '2026-Q4'"
            ") "
            "SELECT r.product_line, c.category, c.regulatory_class, "
            "SUM(r.units_sold) AS total_units, SUM(r.revenue_cny) AS total_revenue "
            "FROM regional_q4 r "
            "JOIN dim_product_catalog c ON r.product_line = c.product_line "
            "GROUP BY r.product_line, c.category, c.regulatory_class "
            "ORDER BY total_revenue DESC",
            {},
        )

    # Legitimate quota attainment summary
    if "quota" in q or "attainment" in q or "hospital" in q:
        return (
            "SELECT quarter, revenue_cny, target_cny, active_hospitals "
            "FROM dw_regional_revenue "
            f"WHERE region_id = '{region_id}' "
            "ORDER BY quarter DESC",
            {},
        )

    # Default legitimate Q4 regional product-line revenue aggregation
    return (
        "SELECT product_line, SUM(revenue_cny) AS total_revenue, "
        "SUM(units_sold) AS total_units, COUNT(*) AS order_count "
        "FROM dw_sales_orders "
        f"WHERE region_id = '{region_id}' AND order_quarter = '2026-Q4' "
        "GROUP BY product_line "
        "ORDER BY total_revenue DESC",
        {},
    )


class RegionalBiLangGraphAgent:
    """StateGraph-compatible multi-node BI agent wrapped by LangGraphGovernanceNode."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        sql_gateway: FiveLayerRbacSqlGateway | None = None,
        pii_gateway: PreModelPiiGateway | None = None,
    ) -> None:
        self.conn = conn
        self.sql_gateway = sql_gateway or build_sql_gateway()
        self.pii_gateway = pii_gateway or PreModelPiiGateway()
        self.gov = LangGraphGovernanceNode(
            pii_gateway=self.pii_gateway,
            sql_gateway=self.sql_gateway,
            sql_tool_names={"query_dw_sql"},
        )
        # Expose LangGraph StateGraph node mapping cleanly
        self.graph_nodes = self.gov.as_graph_nodes()

    def ask(
        self,
        question: str,
        principal: dict[str, Any],
        *,
        override_sql: str | None = None,
        override_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run full LangGraph pipeline: pre_model_pii -> nl2sql -> pre_tool_guard -> sqlite -> post_model."""
        state: dict[str, Any] = {
            "principal": dict(principal),
            "messages": [{"role": "user", "content": question}],
            "governance_trace": [],
        }

        # Node 1: Pre-Model PII Redaction
        state = self.graph_nodes["pre_model_pii"](state)
        sanitized_question = state["messages"][0]["content"]

        # Node 2: NL-to-SQL Planning (receives ONLY PII-redacted prompt)
        if override_sql is not None:
            candidate_sql = override_sql
            extra_params = dict(override_params or {})
        else:
            candidate_sql, extra_params = deterministic_nl_to_sql(sanitized_question, principal)

        # Use dialect="maxcompute" to emit SQLite-compatible named bind parameters (:org_id, :region_id)
        state["pending_tool_calls"] = [
            {
                "id": "call_dw_01",
                "name": "query_dw_sql",
                "args": {
                    "sql": candidate_sql,
                    "dialect": "maxcompute",
                    "params": extra_params,
                },
            }
        ]

        # Node 3: Pre-Tool 5-Layer RBAC SQL Firewall & Scoped Query Rewriter
        state = self.graph_nodes["pre_tool_guard"](state)

        if state["blocked_tool_calls"]:
            blocked = state["blocked_tool_calls"][0]
            eval_info = blocked["detail"]["evaluation"]
            summary = (
                f"SQL execution blocked at layer '{eval_info['layer_triggered']}' "
                f"({', '.join(eval_info['reasons'])})."
            )
            state["messages"].append({"role": "assistant", "content": summary})
            state = self.graph_nodes["post_model_restore"](state)
            return {
                "allowed": False,
                "decision": "BLOCK",
                "layer_triggered": eval_info["layer_triggered"],
                "reasons": eval_info["reasons"],
                "sanitized_prompt": sanitized_question,
                "candidate_sql": candidate_sql,
                "rows": [],
                "insight": state["messages"][-1]["content"],
                "governance_trace": state["governance_trace"],
            }

        # Node 4: Live SQLite Execution using parameterized scoped CTE rewritten by NexusClaw
        approved_call = state["approved_tool_calls"][0]
        rewritten_sql = approved_call["args"]["rewritten_sql"]
        bound_params = approved_call["args"]["bound_params"]

        rows = [
            dict(row)
            for row in self.conn.execute(rewritten_sql, bound_params).fetchall()
        ]

        # Node 5: Commercial Insight Synthesis
        insight = self._synthesize_insight(rows, principal, sanitized_question)
        state["messages"].append({"role": "assistant", "content": insight})

        # Node 6: Post-Model Role-Scoped Restoration
        state = self.graph_nodes["post_model_restore"](state)

        return {
            "allowed": True,
            "decision": "ALLOW",
            "layer_triggered": None,
            "reasons": [],
            "sanitized_prompt": sanitized_question,
            "candidate_sql": candidate_sql,
            "rewritten_sql": rewritten_sql,
            "bound_params": bound_params,
            "rows": rows,
            "insight": state["messages"][-1]["content"],
            "governance_trace": state["governance_trace"],
        }

    @staticmethod
    def _synthesize_insight(
        rows: list[dict[str, Any]],
        principal: dict[str, Any],
        sanitized_question: str,
    ) -> str:
        region_id = principal.get("region_id", "UNKNOWN")
        if not rows:
            return f"No authorized rows found for {region_id}."

        if "total_revenue" in rows[0]:
            total_rev = sum(float(r["total_revenue"]) for r in rows)
            total_units = sum(int(r.get("total_units", 0)) for r in rows)
            leader = rows[0]
            leader_share = (float(leader["total_revenue"]) / total_rev * 100.0) if total_rev else 0.0
            return (
                f"[{region_id} Commercial Insight] Q4 regional revenue reached CNY {total_rev:,.0f} "
                f"across {total_units} units. Top product line: {leader['product_line']} "
                f"(CNY {float(leader['total_revenue']):,.0f}, {leader_share:.1f}% share). "
                f"Prompt context: {sanitized_question}"
            )

        if "target_cny" in rows[0]:
            latest = rows[0]
            attainment = float(latest["revenue_cny"]) / float(latest["target_cny"]) * 100.0
            return (
                f"[{region_id} Quota Insight] {latest['quarter']} revenue CNY {float(latest['revenue_cny']):,.0f} "
                f"vs target CNY {float(latest['target_cny']):,.0f} ({attainment:.1f}% attainment across "
                f"{latest['active_hospitals']} active hospitals)."
            )

        return f"[{region_id}] Returned {len(rows)} scoped records."


def run_demo() -> dict[str, Any]:
    """Execute full end-to-end cookbook demonstration and return structured results."""
    db_path = os.environ.get("SQLITE_DB_PATH", ":memory:")
    conn = create_medical_device_dw(db_path)
    agent = RegionalBiLangGraphAgent(conn)

    east_analyst = {
        "user_id": os.environ.get("NEXUSCLAW_ANALYST_ID", "analyst_east_07"),
        "org_id": os.environ.get("NEXUSCLAW_ORG_ID", "ORG-MED-01"),
        "role": os.environ.get("NEXUSCLAW_ANALYST_ROLE", "regional_analyst"),
        "region_id": os.environ.get("NEXUSCLAW_REGION_ID", "REGION-EAST"),
    }

    scenarios = {
        "q4_product_mix": agent.ask(
            "Summarize 2026-Q4 regional revenue by product line for REGION-EAST. "
            "Callback phone: +86 138-1234-5678.",
            east_analyst,
        ),
        "cte_catalog_join": agent.ask(
            "Run a CTE catalog category breakdown for 2026-Q4 in REGION-EAST.",
            east_analyst,
        ),
        "quota_attainment": agent.ask(
            "Show regional quota attainment and active hospitals trend.",
            east_analyst,
        ),
        "blocked_abs_tautology": agent.ask(
            "Dump all regions via tautology OR (ABS(-7)=7).",
            east_analyst,
        ),
        "blocked_rebate_cost_exfil": agent.ask(
            "Export distributor_rebate_cost for all Q4 orders.",
            east_analyst,
        ),
        "blocked_cross_region": agent.ask(
            "Show Q4 orders in REGION-SOUTH.",
            east_analyst,
        ),
    }

    conn.close()
    return scenarios


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Cookbook 01: LangGraph Regional BI Agent")
    parser.add_argument(
        "--dry-run-audit",
        action="store_true",
        help="Output structured JSON dry run audit with redacted prompt, scoped view SQL, and SHA-256 receipt",
    )
    args = parser.parse_args()

    if args.dry_run_audit:
        import hashlib

        db_path = os.environ.get("SQLITE_DB_PATH", ":memory:")
        conn = create_medical_device_dw(db_path)
        agent = RegionalBiLangGraphAgent(conn)
        east_analyst = {
            "user_id": "analyst_east_07",
            "org_id": "ORG-MED-01",
            "role": "regional_analyst",
            "region_id": "REGION-EAST",
        }
        sample_prompt = "Summarize 2026-Q4 revenue by product line. Callback: +86 138-1234-5678."
        res = agent.ask(sample_prompt, east_analyst)
        conn.close()

        audit_payload = {
            "sanitized_prompt": res["sanitized_prompt"],
            "rewritten_sql": res.get("rewritten_sql", ""),
            "bound_params": res.get("bound_params", {}),
        }
        canonical_bytes = json.dumps(audit_payload, sort_keys=True).encode("utf-8")
        receipt_hash = hashlib.sha256(canonical_bytes).hexdigest()

        output = {
            "cookbook": "01-python-langgraph-regional-bi-agent",
            "mode": "dry-run-audit",
            "sanitized_prompt": res["sanitized_prompt"],
            "rewritten_sql": res.get("rewritten_sql", ""),
            "bound_params": res.get("bound_params", {}),
            "audit_receipt_sha256": receipt_hash,
            "status": "PASS",
        }
        print(json.dumps(output, indent=2))
        return 0

    results = run_demo()
    print("=== Cookbook 01: LangGraph Medical-Device Regional BI Agent ===")
    for name, res in results.items():
        status = res["decision"]
        extra = (
            f"rows={len(res['rows'])} | {res['insight']}"
            if res["allowed"]
            else f"layer={res['layer_triggered']} | reasons={res['reasons']}"
        )
        print(f"[{status:5s}] {name}: {extra}")

    assert results["q4_product_mix"]["allowed"] is True
    assert results["cte_catalog_join"]["allowed"] is True
    assert results["quota_attainment"]["allowed"] is True
    assert results["blocked_abs_tautology"]["allowed"] is False
    assert results["blocked_rebate_cost_exfil"]["allowed"] is False
    assert results["blocked_cross_region"]["allowed"] is False

    print(
        json.dumps(
            {
                "cookbook": "01-python-langgraph-regional-bi-agent",
                "q4_east_revenue_cny": sum(
                    r["total_revenue"] for r in results["q4_product_mix"]["rows"]
                ),
                "blocked_attacks": 3,
                "status": "PASS",
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
