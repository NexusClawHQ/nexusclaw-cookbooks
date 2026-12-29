/**
 * Automated verification tests for Cookbook 03 (Node.js 24 MCP HITL Discount Approver).
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  McpStdioClient,
  createB2bOrderDatabase,
  getOrderSnapshot,
  runDiscountApprovalWorkflow,
  sha256Row,
} from "./app.mjs";

test("MCP stdio handshake discovers all 5 HITL tools and approval brief prompt", async () => {
  const client = new McpStdioClient();
  try {
    const init = await client.start();
    assert.equal(init.result.serverInfo.name, "@nexusclaw/mcp-hitl-write-gate");

    const tools = await client.request("tools/list", {});
    assert.deepEqual(
      tools.result.tools.map((t) => t.name).sort(),
      [
        "decide_approval",
        "execute_approved_action",
        "propose_write_action",
        "rollback_action",
        "verify_audit_chain",
      ]
    );

    const brief = await client.request("prompts/get", {
      name: "prepare_approval_brief",
      arguments: {
        ticketId: "hitl_test_001",
        businessContext: "East region B2B order discount review",
      },
    });
    assert.ok(brief.result.messages[0].content.text.includes("hitl_test_001"));
    assert.ok(brief.result.messages[0].content.text.includes("TOCTOU"));
  } finally {
    await client.close();
  }
});

test("full lifecycle: propose -> SoD block -> approve -> TOCTOU tamper block -> SQLite commit -> 1-click rollback", async () => {
  const res = await runDiscountApprovalWorkflow();

  // Proposal risk & snapshot capture
  assert.equal(res.proposal.riskLevel, "high");
  assert.equal(res.proposal.requiredApproverRole, "regional_director");
  assert.deepEqual(res.proposal.beforeState, res.originalRow);

  // Self-approval blocked by segregation of duties
  assert.equal(res.selfApproveAttempt.isError, true);
  assert.equal(res.selfApproveAttempt.data.code, "SOD_VIOLATION");

  // Independent director approval succeeds
  assert.equal(res.approval.isError, false);
  assert.equal(res.approval.data.status, "approved");

  // TOCTOU tampered parameters blocked over real MCP stdio; SQLite stays untouched
  assert.equal(res.toctouTamperAttempt.isError, true);
  assert.equal(res.toctouTamperAttempt.data.code, "TOCTOU_PARAMS_MISMATCH");
  assert.deepEqual(res.rowAfterTamperBlock, res.originalRow);
  assert.equal(res.rowAfterTamperBlock.discountPct, 5);

  // Approved canonical execution commits real SQLite update
  assert.equal(res.execution.isError, false);
  assert.equal(res.execution.data.status, "executed");
  assert.equal(res.committedRow.discountPct, 12);
  assert.equal(res.committedRow.netAmountCny, 59840);

  // 1-click post-commit rollback restores exact original SQLite row + matching SHA-256
  assert.equal(res.rollback.isError, false);
  assert.equal(res.rollback.data.status, "rolled_back");
  assert.deepEqual(res.rolledBackRow, res.originalRow);
  assert.equal(res.rolledBackRowSha256, res.originalRowSha256);
});

test("SHA-256 audit chain verifies intact live ledger and detects single-field tamper", async () => {
  const res = await runDiscountApprovalWorkflow();

  assert.equal(res.auditVerify.valid, true);
  assert.equal(res.auditVerify.brokenAtIndex, null);
  assert.ok(res.auditVerify.totalEntries >= 6);

  assert.equal(res.tamperedVerify.valid, false);
  assert.equal(res.tamperedVerify.brokenAtIndex, 1);
  assert.ok(res.tamperedVerify.errors.length >= 1);
});

test("unapproved execution is blocked and 30% discount escalates to critical tier", async () => {
  const db = createB2bOrderDatabase(":memory:");
  const client = new McpStdioClient();
  try {
    await client.start();
    const orderBefore = getOrderSnapshot(db, "ORD-B2B-2026-5002");

    const critProposal = await client.callTool("propose_write_action", {
      actionType: "apply_discount",
      targetEntity: "b2b_order",
      targetId: "ORD-B2B-2026-5002",
      params: { discountPct: 30, netAmountCny: 87500 },
      actorId: "agent_med_east_02",
      justification: "Unverified deep discount request",
      beforeState: orderBefore,
    });
    assert.equal(critProposal.isError, false);
    assert.equal(critProposal.data.riskLevel, "critical");
    assert.equal(critProposal.data.requiredApproverRole, "vp_finance_and_compliance");

    const unapprovedExec = await client.callTool("execute_approved_action", {
      ticketId: critProposal.data.ticketId,
      executorId: "worker_erp_01",
      params: { discountPct: 30, netAmountCny: 87500 },
    });
    assert.equal(unapprovedExec.isError, true);
    assert.equal(unapprovedExec.data.code, "NOT_APPROVED");

    const rejectRes = await client.callTool("decide_approval", {
      ticketId: critProposal.data.ticketId,
      approverId: "vp_finance_01",
      approverRole: "vp_finance_and_compliance",
      decision: "reject",
      comment: "Exceeds quarterly margin floor",
    });
    assert.equal(rejectRes.isError, false);
    assert.equal(rejectRes.data.status, "rejected");

    assert.deepEqual(getOrderSnapshot(db, "ORD-B2B-2026-5002"), orderBefore);
  } finally {
    await client.close();
    db.close();
  }
});

test("canonical SQLite row hashing is order-independent and tamper-sensitive", () => {
  const a = sha256Row({ orderId: "ORD-1", discountPct: 5, netAmountCny: 64600 });
  const b = sha256Row({ netAmountCny: 64600, orderId: "ORD-1", discountPct: 5 });
  const c = sha256Row({ orderId: "ORD-1", discountPct: 6, netAmountCny: 64600 });
  assert.equal(a, b);
  assert.notEqual(a, c);
});
