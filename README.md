# nexusclaw-cookbooks (v1.1.0)

[![CI](https://github.com/NexusClawHQ/nexusclaw-cookbooks/actions/workflows/ci.yml/badge.svg)](https://github.com/NexusClawHQ/nexusclaw-cookbooks/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/NexusClawHQ/nexusclaw-cookbooks?label=release)](https://github.com/NexusClawHQ/nexusclaw-cookbooks/releases/tag/v1.1.0) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE) [![Good First Issues](https://img.shields.io/github/issues/NexusClawHQ/nexusclaw-cookbooks/good%20first%20issue?label=good%20first%20issues&color=7057ff)](https://github.com/NexusClawHQ/nexusclaw-cookbooks/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) [![5-Cookbooks](https://img.shields.io/badge/live-5-Cookbooks-0f766e.svg)](https://nexusclawhq.github.io/integrations/)

> **Live Portal & Docs**: [https://nexusclawhq.github.io/integrations/](https://nexusclawhq.github.io/integrations/) · **All 6 Repos & 281-Page Knowledge Hub**: [https://nexusclawhq.github.io/](https://nexusclawhq.github.io/)

<!-- ORG-CALLOUT:nexusclaw-cookbooks -->
> **Part of the [NexusClaw AI-Native Enterprise Organizational Operating System](https://nexusclawhq.github.io/)**
>
> **Why this repo exists inside the Org OS**: Abstract architecture diagrams rarely survive contact with real store handovers or regional P&L spreadsheets. `nexusclaw-cookbooks` translates the **NexusClaw AI-Native Org OS** into **5 standalone, zero-dependency end-to-end operating blueprints**—covering 6-role showroom-to-factory handover in custom manufacturing, 7-region sales BI over scoped data-warehouse views in medical devices, MCP exception-only discount approvals with TOCTOU checks and rollback, Java 17 Spring AI ERP guards, and Web-Standards edge privacy proxies.
>
> **Explore the full Org OS**: [10-Role Day-in-the-Life Theater](https://nexusclawhq.github.io/roles/) | [CEO/COO Wait-Cost Calculator & AI-Org Simulator (#21-#22)](https://nexusclawhq.github.io/tools-v10/) | [Org-OS Whitepaper & 5 Software Comparisons](https://nexusclawhq.github.io/org-os/) | [FLG-21 Org-Latency Benchmark](https://nexusclawhq.github.io/reports/flg21-org-bottleneck-benchmark-en.html)
<!-- /ORG-CALLOUT:nexusclaw-cookbooks -->

> **Objective Applicability Boundary**: For 1-2 week prototypes, personal assistants, or non-regulated single-team demos, lightweight builders such as **Dify**, **Coze**, or **n8n** provide faster visual iteration. Use these cookbooks when your team is building production-oriented multi-tenant enterprise AI workflows requiring deterministic SQL RBAC, pre-model PII redaction, 5D handover archives, MCP HITL rollback gates, and edge privacy proxies.

## 5 Standalone End-to-End Cookbooks (Zero External Dependencies)

This standalone repository includes locally vendored zero-dependency NexusClaw SDKs under `vendor/` (`python/`, `java17/`, `edge-ts/`, `mcp-hitl-write-gate/`) so every single cookbook compiles and executes completely offline in an isolated directory with zero parent repository dependencies.

| # | Cookbook Directory | Stack | Enterprise Scenario |
| --- | --- | --- | --- |
| 1 | `cookbook-01-python-langgraph-regional-bi-agent/` | Python 3 + stdlib `sqlite3` | Medical device manufacturer regional sales BI agent with 5-layer SQL firewall and LangGraph governance node |
| 2 | `cookbook-02-python-custom-furniture-3d-archive-agent/` | Python 3 + CrewAI adapter | Leading custom furniture enterprise 6-stage showroom-to-factory 3D archive handover with PII vault and BOM/SKU preservation |
| 3 | `cookbook-03-node-mcp-hitl-discount-approver/` | Node.js 24 + `node:sqlite` + MCP stdio | B2B discount approver with real MCP stdio HITL server, Segregation of Duties, TOCTOU rejection, and 1-click SQLite rollback |
| 4 | `cookbook-04-java17-spring-ai-pii-and-sql-guard/` | OpenJDK 17 (`-Werror` + `-ea`) | Spring AI-compatible PII redaction, SQL firewall, and HITL rollback compiled cleanly from vendored Java 17 sources |
| 5 | `cookbook-05-edge-worker-pre-model-pii-proxy/` | Web Standards ESM (Node 24 / Workers / Deno) | Pure Web-Standards OpenAI `/v1/chat/completions` pre-model PII proxy with role-scoped restoration and SHA-256 receipts |

## Standalone Quickstart

Requires Python 3.10+, Node.js 24+, and OpenJDK 17 (zero third-party packages).

```bash
# Verify all 5 cookbooks end-to-end
bash scripts/run-all-cookbooks.sh
```

## License

Apache License 2.0. See [LICENSE](./LICENSE).
