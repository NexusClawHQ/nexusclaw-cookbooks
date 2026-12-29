#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Resolve verified local toolchains cleanly
if [[ -x "/opt/homebrew/bin/python3" ]]; then
    PYTHON="/opt/homebrew/bin/python3"
else
    PYTHON="$(command -v python3)"
fi

if [[ -x "/opt/homebrew/bin/node" ]]; then
    NODE="/opt/homebrew/bin/node"
else
    NODE="$(command -v node)"
fi

if [[ -x "/opt/homebrew/opt/openjdk@17/bin/javac" && -x "/opt/homebrew/opt/openjdk@17/bin/java" ]]; then
    JAVAC="/opt/homebrew/opt/openjdk@17/bin/javac"
    JAVA="/opt/homebrew/opt/openjdk@17/bin/java"
else
    JAVAC="$(command -v javac)"
    JAVA="$(command -v java)"
fi

echo "========================================================================"
echo " NexusClaw Standalone Cookbooks v1.1.0: End-to-End Verification (5/5)"
echo "========================================================================"
echo "Python : $("${PYTHON}" --version 2>&1)"
echo "Node.js: $("${NODE}" --version 2>&1)"
echo "Java   : $("${JAVAC}" -version 2>&1)"
echo "------------------------------------------------------------------------"

PASS_COUNT=0
TOTAL_COUNT=5

echo ""
echo "[1/5] Cookbook 01: Python LangGraph Regional BI Agent (SQLite + 5-Layer SQL Firewall)"
(
    cd "${ROOT_DIR}/cookbook-01-python-langgraph-regional-bi-agent"
    "${PYTHON}" app.py
    "${PYTHON}" -m unittest discover -s . -p "test_*.py" -v
)
PASS_COUNT=$((PASS_COUNT + 1))

echo ""
echo "[2/5] Cookbook 02: Python Custom-Furniture 3D Archive Agent (PII + 3D Archive + CrewAI)"
(
    cd "${ROOT_DIR}/cookbook-02-python-custom-furniture-3d-archive-agent"
    "${PYTHON}" app.py
    "${PYTHON}" -m unittest discover -s . -p "test_*.py" -v
)
PASS_COUNT=$((PASS_COUNT + 1))

echo ""
echo "[3/5] Cookbook 03: Node.js 24 MCP HITL Discount Approver (node:sqlite + real MCP stdio)"
(
    cd "${ROOT_DIR}/cookbook-03-node-mcp-hitl-discount-approver"
    "${NODE}" app.mjs
    "${NODE}" --test test.mjs
)
PASS_COUNT=$((PASS_COUNT + 1))

echo ""
echo "[4/5] Cookbook 04: Java 17 Spring AI PII, SQL Firewall & HITL Rollback Guard"
(
    cd "${ROOT_DIR}/cookbook-04-java17-spring-ai-pii-and-sql-guard"
    bash ./run.sh
)
PASS_COUNT=$((PASS_COUNT + 1))

echo ""
echo "[5/5] Cookbook 05: Edge Worker Pre-Model PII Proxy (OpenAI /v1/chat/completions)"
(
    cd "${ROOT_DIR}/cookbook-05-edge-worker-pre-model-pii-proxy"
    "${NODE}" -e '
      import worker from "./worker.mjs";
      const req = new Request("https://edge-gateway.example/v1/chat/completions", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-nexusclaw-role": "frontline_agent"
        },
        body: JSON.stringify({
          model: "gpt-4o-mini",
          messages: [{ role: "user", content: "Callback phone 13812345678 for SKU-CAB-2026-088." }]
        })
      });
      const res = await worker.fetch(req);
      const data = await res.json();
      if (res.status !== 200 || data.choices[0].message.content.includes("13812345678")) {
        throw new Error("Smoke invocation failed");
      }
      console.log("=== Cookbook 05 Smoke Run ===");
      console.log(JSON.stringify({
        status: res.status,
        appliedRole: res.headers.get("x-nexusclaw-role-applied"),
        piiRedacted: res.headers.get("x-nexusclaw-pii-redacted"),
        reply: data.choices[0].message.content,
        receiptSha256: data.nexusclaw_receipt.receipt_sha256
      }, null, 2));
    '
    "${NODE}" --test test.mjs
)
PASS_COUNT=$((PASS_COUNT + 1))

echo ""
echo "========================================================================"
echo " RESULT: ${PASS_COUNT}/${TOTAL_COUNT} COOKBOOKS + ALL AUTOMATED TESTS PASSED (100%)"
echo "========================================================================"
