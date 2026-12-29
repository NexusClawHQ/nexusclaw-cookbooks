# Security Policy — nexusclaw-cookbooks

## Supported Versions

| Component | Supported Version | Status |
| --- | --- | --- |
| `cookbook-01..02 (Python + vendored nexusclaw-guard)` | `1.1.x` | Supported |
| `cookbook-03 (Node 24 MCP HITL + SQLite)` | `1.1.x` | Supported |
| `cookbook-04 (Java 17 Spring AI Guard)` | `1.1.x` | Supported |
| `cookbook-05 (Web-Standard Edge Worker Proxy)` | `1.1.x` | Supported |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities (such as PII redaction escapes, SQL AST firewall bypasses, capability attenuation breaks, ACL leaks, or hash-chain collisions) in public GitHub issues.

Report them confidentially via one of the following channels:

1. **GitHub Security Advisories:** Use this repository's private "Report a vulnerability" workflow.
2. **Email:** Send a report to `security@nexusclaw.cn` with subject prefix `[SECURITY][nexusclaw-cookbooks]`.

### What to Include

- Affected component and exact release tag or commit SHA.
- Minimal reproducible synthetic test vector demonstrating the bypass (never submit real customer PII).
- Expected security invariant vs observed result.
- Output of local verification command (`bash scripts/run-all-cookbooks.sh`).

## Disclosure Timeline

- **Acknowledgment:** Within 2 business days.
- **Triage & Severity Classification:** Within 5 business days.
- **Patch & Permanent Regression Test:** Target 14 days for high/critical issues; confirmed bypasses are added as deterministic regression tests prior to public disclosure.

## Operational Security Boundaries

These open-source modules enforce deterministic application-layer governance invariants. In production enterprise environments, pair them with network egress controls, least-privilege database roles, KMS-backed key management, and durable WORM audit storage.
