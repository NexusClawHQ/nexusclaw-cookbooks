# Cookbook 04: Java 17 Spring AI Enterprise PII, SQL Firewall & HITL Rollback Guard

## Applicability Boundary

- **When NOT to use this starter**: For 1-2 week proof-of-concept prototypes or lightweight personal automations, visual workflow tools such as Dify, Coze, or n8n let teams iterate faster without JVM build setup.
- **When to use this starter**: For enterprise Java 17 / Spring Boot 3.x / Spring AI / Spring AI Alibaba microservices (such as ERP, CRM, or medical-device regional analytics backends) that require deterministic, zero-dependency, fail-closed governance around outbound LLM prompts, regional data warehouse SQL tools, and transactional HITL write rollbacks.

## What This Cookbook Demonstrates

This zero-dependency OpenJDK 17 starter compiles strictly with `javac --release 17 -Xlint:all -Werror` against the verified `cn.nexusclaw.guard` SDK (`java17-nexusclaw-guard`) and exercises `SpringAiGovernanceInterceptor` end-to-end across 4 production scenarios:

1. **Outbound Customer Prompt PII Tokenization & Role-Scoped Restoration (`aroundModelCall`)**:
   - Redacts statutory-checksum PII (GB 11643-1999 CN ID, Luhn bank card, CN mobile) into deterministic vault tokens before the prompt reaches the LLM while preserving manufacturing BOM/SKU identifiers (`BOM-6222021001123456`, `SKU-CAB-2026-088`).
   - Restores the LLM response strictly by `PreModelPiiGateway.PiiRole`: `FRONTLINE_AGENT` keeps ID/card locked and phone partially masked, `REGIONAL_MANAGER` receives masked values, and `ADMIN_COMPLIANCE` restores original values.
2. **Regional DW SQL Tool Call Firewall (`aroundToolCall` with `ToolKind.SQL_QUERY`)**:
   - Allows legitimate `REGION-EAST` medical-device revenue queries rewritten into parameterized PostgreSQL `$1` queries.
   - Blocks scalar AST tautologies (`OR (ABS(-7)=7)`) at the `RECORD` layer, restricted cost/margin columns (`unit_cost`, `wholesale_margin`) at the `FIELD` layer, and cross-region queries (`REGION-SOUTH`) at the `RECORD` layer.
3. **HITL Write Gate + TOCTOU Block + 1-Click Deterministic Rollback (`aroundToolCall` with `ToolKind.ENTERPRISE_WRITE`)**:
   - Intercepts a 12% B2B VIP discount write (`L3_HITL_REQUIRED`) returning `REQUIRE_HITL` without approval.
   - Pins canonical SHA-256 `paramsHash` and external policy ETag (`policy://q4-vip-2026`), blocks self-approval (separation of duties), and blocks TOCTOU tampered execution (`12% -> 19%`).
   - Executes approved write, archives redacted tool output to `StructuredArchiveGateway`, and executes 1-click post-commit rollback (`rollbackExecution`) restoring the exact SHA-256 pre-write state hash.
4. **SHA-256 Audit Chain Verification**:
   - Cryptographically verifies the interceptor ledger, HITL write ledger, and 3D archive ledger.

## Prerequisites

- OpenJDK 17+ (`javac` and `java`, tested on OpenJDK 17.0.17)
- Zero external Maven downloads needed to run offline via `./run.sh`

## Quickstart (Offline, Under 10 Seconds)

```bash
cp .env.example .env
./run.sh
```

## Project Layout

| File | Purpose |
| :--- | :--- |
| `src/SpringAiEnterpriseCookbookDemo.java` | Full end-to-end Spring AI governance interceptor demo with 33 built-in assertions |
| `run.sh` | Clean OpenJDK 17 compiler (`--release 17 -Xlint:all -Werror`) and runner (`java -ea`) |
| `pom.xml` | Zero-external-dependency Maven project descriptor referencing `cn.nexusclaw:nexusclaw-guard:1.0.0` |
| `.env.example` | Configuration template for org, region, store, and optional Spring AI model endpoint |

## License

Apache License 2.0.
