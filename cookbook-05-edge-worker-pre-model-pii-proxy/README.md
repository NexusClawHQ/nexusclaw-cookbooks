# Cookbook 05: Web-Standard Edge Worker Pre-Model PII Proxy (OpenAI-Compatible)

## Applicability Boundary

- **When NOT to use this starter**: For 1-2 week proof-of-concept demos, local prompt engineering experiments, or single-user scripts with no regulated customer data, direct API calls or lightweight visual tools such as Dify, Coze, or n8n are simpler.
- **When to use this starter**: For production enterprise AI gateways deployed on Cloudflare Workers, Vercel Edge Functions, Deno Deploy, Bun, or Node.js 22+ where every outbound OpenAI-compatible `POST /v1/chat/completions` call must redact statutory-checksum PII *before* payload bytes leave the perimeter and restore tokens *after* model completion strictly by caller privilege tier (`X-NexusClaw-Role`).

## What This Cookbook Demonstrates

This zero-dependency Web-Standard ESM Edge Worker (`worker.mjs`) uses ONLY Web Fetch API (`Request`, `Response`, `Headers`, `URL`) and Web Crypto (`crypto.subtle`) via `@nexusclaw/guard-edge` (zero `node:*` imports inside `worker.mjs`):

1. **OpenAI-Compatible Interception (`POST /v1/chat/completions`)**:
   - Redacts statutory-checksum PII (CN ID, Luhn bank card, IBAN, US SSN, German Steuer-ID, Japanese MyNumber, multilingual mobile numbers) across both string and multimodal array `messages[].content`.
   - Suppresses manufacturing BOM/SKU/pallet hard negatives so industrial telemetry passes through untouched.
2. **Zero-PII Upstream Verification**:
   - Forwards ONLY tokenized `messages[]` to a pluggable `upstreamFetch` handler (or configured `env.UPSTREAM_BASE_URL`), guaranteeing zero raw PII ever reaches external LLM providers.
3. **Role-Scoped Response Restoration (`X-NexusClaw-Role`) + Cryptographic Audit Receipt**:
   - `frontline_agent` (default fail-closed): high-sensitivity ID/card/IBAN tokens remain opaque `[PII_*]`, contact phones are partially masked (`138****5678`).
   - `regional_manager`: all entities are partially masked.
   - `admin_compliance`: restores original values and emits a verifiable SHA-256 `X-NexusClaw-Audit-Receipt` header + `nexusclaw_receipt` body + hash-chained `AsyncHashChainLedger` entry.
   - Unknown/untrusted roles: fail-closed (zero tokens restored).

## Prerequisites

- Node.js 22+ (tested on Node.js v24.10.0) or Cloudflare Workers / Vercel Edge runtime
- Zero external npm packages (`npm install` is NOT required)

## Quickstart (Offline, Under 10 Seconds)

```bash
cp .env.example .env
node --test test.mjs
```

## Project Layout

| File | Purpose |
| :--- | :--- |
| `worker.mjs` | Pure Web-Standard Cloudflare/Vercel Edge Worker module (`export default { fetch }`) |
| `test.mjs` | Automated `node:test` suite verifying zero upstream PII leakage, role restoration tiers, BOM/SKU preservation, multimodal arrays, and audit hash chain |
| `package.json` | Zero-dependency ESM package manifest |
| `.env.example` | Configuration template for upstream OpenAI-compatible endpoint and default role policy |

## License

Apache License 2.0.
