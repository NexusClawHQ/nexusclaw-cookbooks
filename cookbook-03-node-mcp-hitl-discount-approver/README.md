# Cookbook 03: Node.js 24 MCP HITL Discount Approver (SQLite + Live Stdio MCP Gate)

## Applicability Boundary

- **When NOT to use this starter**: For 1-2 week prototypes, read-only Q&A assistants, or personal productivity scripts that never mutate ERP/CRM/pricing tables, lightweight builders such as Dify, Coze, or n8n are simpler to run.
- **When to use this starter**: For enterprise write-capable agents (B2B discount approvals, quota modifications, ERP order updates) where every state mutation must pass risk classification, segregation of duties, cryptographic TOCTOU parameter pinning over MCP, deterministic 1-click post-commit rollback, and tamper-evident SHA-256 audit verification.

## What This Cookbook Demonstrates

This zero-dependency Node.js 24 cookbook pairs built-in `node:sqlite` (`DatabaseSync`) with a **real spawned child process** running `@nexusclaw/mcp-hitl-write-gate` over JSON-RPC 2.0 stdio:

1. **Real SQLite B2B Order Store**: Seeds a live `b2b_orders` SQLite table with desensitized orders for a leading custom furniture enterprise and a medical device manufacturer.
2. **Real MCP Stdio Client Handshake**: Spawns `@nexusclaw/mcp-hitl-write-gate`, negotiates MCP `initialize`, `notifications/initialized`, `tools/list`, and fetches the `prepare_approval_brief` prompt.
3. **High-Risk Proposal & Segregation of Duties**: Proposes a 12% B2B discount update on `ORD-B2B-2026-5001` with the live SQLite pre-write row snapshot locked under canonical SHA-256 `paramsHash`; proves requester self-approval is blocked (`SOD_VIOLATION`).
4. **TOCTOU Tampering Blocked Over Real MCP Stdio**: After an independent `regional_director` approves `discountPct: 12`, a tampered execution attempt (`discountPct: 28`) is rejected with `TOCTOU_PARAMS_MISMATCH` while the SQLite row stays untouched.
5. **Approved SQLite Commit & 1-Click Post-Commit Rollback**:
   - Executes with exact canonical parameters (even with reordered object keys), commits the real SQLite `UPDATE`, and verifies the live row changed (`5% -> 12%`).
   - Triggers `rollback_action` over MCP stdio, restores the exact original SQLite row (`12% -> 5%`), and confirms SHA-256 row-state equality before write vs. after rollback.
6. **SHA-256 Audit Chain Verification**: Verifies the live audit hash chain via `verify_audit_chain` and proves single-byte tampering in an exported ledger copy is detected.

## Prerequisites

- Node.js 22.5+ / Node.js 24+ (tested on Node.js v24.10.0 with built-in `node:sqlite` and `node:test`)
- Zero external npm packages (`npm install` is NOT required)

## Quickstart (Offline, Under 15 Seconds)

```bash
cp .env.example .env
node app.mjs
node --test test.mjs
```

## Project Layout

| File | Purpose |
| :--- | :--- |
| `app.mjs` | End-to-end B2B discount approver with `node:sqlite` and live MCP stdio client |
| `test.mjs` | Automated `node:test` suite verifying MCP handshake, SoD, TOCTOU block, SQLite commit/rollback, and SHA-256 chain |
| `package.json` | Zero-dependency ESM package manifest |
| `.env.example` | Configuration template for SQLite DB path, actor/approver IDs, and MCP server binary override |

## License

Apache License 2.0.
