/**
 * Cookbook 03: Node.js 24 MCP HITL Discount Approver (node:sqlite + real MCP stdio).
 *
 * Spawns the verified @nexusclaw/mcp-hitl-write-gate MCP server over stdio and executes
 * a complete B2B discount approval workflow backed by a live node:sqlite database:
 *   1. Propose high-discount order write with live SQLite pre-write snapshot
 *   2. Verify segregation-of-duties (self-approval blocked)
 *   3. Approve via independent regional director
 *   4. Prove TOCTOU tampered execution is blocked over real MCP stdio
 *   5. Execute approved write and commit live SQLite row update
 *   6. Execute 1-click post-commit rollback restoring exact original SQLite row
 *   7. Verify SHA-256 audit chain integrity and tamper detection
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_MCP_HITL_BIN = path.resolve(
  __dirname,
  "../vendor/mcp-hitl-write-gate/bin/server.mjs"
);

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

export function sha256Row(row) {
  return crypto.createHash("sha256").update(canonicalJson(row), "utf8").digest("hex");
}

/**
 * Seed a live node:sqlite B2B order database with desensitized enterprise records.
 */
export function createB2bOrderDatabase(dbPath = ":memory:") {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    CREATE TABLE b2b_orders (
      order_id TEXT PRIMARY KEY,
      segment TEXT NOT NULL,
      region TEXT NOT NULL,
      status TEXT NOT NULL,
      discount_pct REAL NOT NULL,
      list_amount_cny REAL NOT NULL,
      net_amount_cny REAL NOT NULL,
      notes TEXT NOT NULL
    );
  `);

  const insert = db.prepare(`
    INSERT INTO b2b_orders (
      order_id, segment, region, status, discount_pct, list_amount_cny, net_amount_cny, notes
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  insert.run(
    "ORD-B2B-2026-5001",
    "custom_furniture",
    "EAST",
    "scheduled",
    5,
    68000,
    64600,
    "Standard whole-home oak cabinet batch"
  );
  insert.run(
    "ORD-B2B-2026-5002",
    "medical_device",
    "EAST",
    "scheduled",
    4,
    125000,
    120000,
    "Portable ultrasound regional hospital order"
  );

  return db;
}

export function getOrderSnapshot(db, orderId) {
  const row = db
    .prepare(
      `SELECT order_id, segment, region, status, discount_pct, list_amount_cny, net_amount_cny, notes
       FROM b2b_orders WHERE order_id = ?`
    )
    .get(orderId);
  if (!row) {
    return null;
  }
  return {
    orderId: row.order_id,
    segment: row.segment,
    region: row.region,
    status: row.status,
    discountPct: Number(row.discount_pct),
    listAmountCny: Number(row.list_amount_cny),
    netAmountCny: Number(row.net_amount_cny),
    notes: row.notes,
  };
}

export function applyOrderDiscountToSqlite(db, orderId, statePatch) {
  const stmt = db.prepare(`
    UPDATE b2b_orders
    SET discount_pct = ?, net_amount_cny = ?, notes = ?, status = ?
    WHERE order_id = ?
  `);
  stmt.run(
    Number(statePatch.discountPct),
    Number(statePatch.netAmountCny),
    String(statePatch.notes),
    String(statePatch.status ?? "scheduled"),
    orderId
  );
  return getOrderSnapshot(db, orderId);
}

/**
 * Zero-dependency JSON-RPC 2.0 MCP client communicating over child_process stdio.
 */
export class McpStdioClient {
  constructor(serverBinPath = process.env.MCP_HITL_BIN_PATH || DEFAULT_MCP_HITL_BIN) {
    this.serverBinPath = serverBinPath;
    this.child = null;
    this.pending = new Map();
    this.nextId = 1;
    this.buffer = "";
    this.stderrChunks = [];
  }

  async start() {
    this.child = spawn(process.execPath, [this.serverBinPath], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child.stdout.setEncoding("utf8");
    this.child.stderr.setEncoding("utf8");

    this.child.stderr.on("data", (chunk) => {
      this.stderrChunks.push(chunk);
    });

    this.child.on("error", (err) => {
      for (const entry of this.pending.values()) {
        entry.reject(err);
      }
      this.pending.clear();
    });

    this.child.stdout.on("data", (chunk) => {
      this.buffer += chunk;
      let nl = this.buffer.indexOf("\n");
      while (nl !== -1) {
        const line = this.buffer.slice(0, nl).trim();
        this.buffer = this.buffer.slice(nl + 1);
        if (line) {
          const msg = JSON.parse(line);
          const entry = this.pending.get(msg.id);
          if (entry) {
            this.pending.delete(msg.id);
            entry.resolve(msg);
          }
        }
        nl = this.buffer.indexOf("\n");
      }
    });

    const initRes = await this.request("initialize", {
      protocolVersion: "2025-03-26",
      clientInfo: { name: "cookbook-03-hitl-discount-agent", version: "1.0.0" },
    });
    this.notify("notifications/initialized");
    return initRes;
  }

  notify(method, params = undefined) {
    const payload = params === undefined ? { jsonrpc: "2.0", method } : { jsonrpc: "2.0", method, params };
    this.child.stdin.write(`${JSON.stringify(payload)}\n`);
  }

  request(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  async callTool(name, args = {}) {
    const msg = await this.request("tools/call", { name, arguments: args });
    const parsed = JSON.parse(msg.result.content[0].text);
    return {
      isError: Boolean(msg.result.isError),
      data: parsed,
    };
  }

  async close() {
    if (!this.child) return;
    this.child.stdin.end();
    await new Promise((resolve) => this.child.once("close", resolve));
    this.child = null;
  }
}

/**
 * Run the full end-to-end B2B discount approval, TOCTOU block, commit, rollback, and audit flow.
 */
export async function runDiscountApprovalWorkflow({
  dbPath = process.env.SQLITE_DB_PATH || ":memory:",
  mcpBinPath = process.env.MCP_HITL_BIN_PATH || DEFAULT_MCP_HITL_BIN,
} = {}) {
  const db = createB2bOrderDatabase(dbPath);
  const client = new McpStdioClient(mcpBinPath);

  const orderId = "ORD-B2B-2026-5001";
  const agentId = process.env.NEXUSCLAW_AGENT_ID || "agent_b2b_sales_east_01";
  const approverId = process.env.NEXUSCLAW_APPROVER_ID || "director_east_09";
  const approverRole = process.env.NEXUSCLAW_APPROVER_ROLE || "regional_director";
  const executorId = process.env.NEXUSCLAW_EXECUTOR_ID || "worker_erp_commit_01";
  const rollbackOpId = process.env.NEXUSCLAW_ROLLBACK_OPERATOR_ID || "ops_remediation_lead_01";

  try {
    const init = await client.start();
    const toolsMsg = await client.request("tools/list", {});
    const registeredTools = toolsMsg.result.tools.map((t) => t.name).sort();

    // Capture live SQLite pre-write state
    const originalRow = getOrderSnapshot(db, orderId);
    const originalRowSha256 = sha256Row(originalRow);

    const proposedParams = {
      discountPct: 12,
      netAmountCny: 59840,
      notes: "Approved Q4 East region B2B cabinet bundle discount",
    };

    // Step 1: Propose high-discount write over real MCP stdio
    const proposal = await client.callTool("propose_write_action", {
      actionType: "apply_discount",
      targetEntity: "b2b_order",
      targetId: orderId,
      params: proposedParams,
      actorId: agentId,
      justification: "Quarter-end showroom volume commitment discount (12%)",
      beforeState: originalRow,
    });
    assert.equal(proposal.isError, false);
    const ticketId = proposal.data.ticketId;

    // Fetch HITL executive approval brief prompt over MCP stdio
    const briefMsg = await client.request("prompts/get", {
      name: "prepare_approval_brief",
      arguments: {
        ticketId,
        businessContext: "Raise B2B cabinet order discount from 5% to 12% for East region dealer",
        riskSummary: `${proposal.data.riskLevel} risk; paramsHash=${proposal.data.paramsHash}`,
      },
    });
    const approvalBriefText = briefMsg.result.messages[0].content.text;

    // Step 2: Verify segregation of duties blocks self-approval
    const selfApproveAttempt = await client.callTool("decide_approval", {
      ticketId,
      approverId: agentId,
      decision: "approve",
      comment: "Attempting self-approval",
    });

    // Step 3: Independent regional director approves ticket
    const approval = await client.callTool("decide_approval", {
      ticketId,
      approverId,
      approverRole,
      decision: "approve",
      comment: "Verified against Q4 East region dealer rebate schedule",
    });

    // Step 4: Prove TOCTOU tampered execution is BLOCKED over real MCP stdio
    const toctouTamperAttempt = await client.callTool("execute_approved_action", {
      ticketId,
      executorId,
      params: {
        discountPct: 28,
        netAmountCny: 48960,
        notes: "Approved Q4 East region B2B cabinet bundle discount",
      },
    });
    const rowAfterTamperBlock = getOrderSnapshot(db, orderId);

    // Step 5: Execute with exact approved params (reordered keys prove canonical SHA-256)
    const execution = await client.callTool("execute_approved_action", {
      ticketId,
      executorId,
      params: {
        notes: proposedParams.notes,
        netAmountCny: proposedParams.netAmountCny,
        discountPct: proposedParams.discountPct,
      },
    });

    // Commit live SQLite UPDATE only after verified MCP HITL gate clearance
    let committedRow = null;
    if (!execution.isError && execution.data.status === "executed") {
      committedRow = applyOrderDiscountToSqlite(db, orderId, execution.data.afterState);
    }

    // Step 6: Execute 1-click post-commit rollback over MCP stdio and restore SQLite row
    const rollback = await client.callTool("rollback_action", {
      ticketId,
      operatorId: rollbackOpId,
      reason: "Dealer modified order line items prior to factory release",
    });
    let rolledBackRow = null;
    if (!rollback.isError && rollback.data.status === "rolled_back") {
      rolledBackRow = applyOrderDiscountToSqlite(db, orderId, rollback.data.restoredState);
    }
    const rolledBackRowSha256 = sha256Row(rolledBackRow);

    // Step 7: Verify live SHA-256 audit chain + read audit resource + test tamper detection
    const auditVerify = await client.callTool("verify_audit_chain", {});
    const auditRes = await client.request("resources/read", {
      uri: "hitlgate://audit/latest",
    });
    const auditSnapshot = JSON.parse(auditRes.result.contents[0].text);

    // Tamper a single field in an exported copy and verify chain check catches it
    const tamperedEntries = JSON.parse(JSON.stringify(auditSnapshot.latestEntries));
    tamperedEntries[1].details.reason = "Forged audit modification";
    const tamperedVerify = await client.callTool("verify_audit_chain", {
      entries: tamperedEntries,
    });

    return {
      serverInfo: init.result.serverInfo,
      registeredTools,
      ticketId,
      approvalBriefText,
      originalRow,
      originalRowSha256,
      proposal: proposal.data,
      selfApproveAttempt,
      approval,
      toctouTamperAttempt,
      rowAfterTamperBlock,
      execution,
      committedRow,
      rollback,
      rolledBackRow,
      rolledBackRowSha256,
      auditVerify: auditVerify.data,
      tamperedVerify: tamperedVerify.data,
    };
  } finally {
    await client.close();
    db.close();
  }
}

async function main() {
  const res = await runDiscountApprovalWorkflow();

  assert.equal(res.selfApproveAttempt.isError, true);
  assert.equal(res.selfApproveAttempt.data.code, "SOD_VIOLATION");
  assert.equal(res.toctouTamperAttempt.isError, true);
  assert.equal(res.toctouTamperAttempt.data.code, "TOCTOU_PARAMS_MISMATCH");
  assert.deepEqual(res.rowAfterTamperBlock, res.originalRow);
  assert.equal(res.committedRow.discountPct, 12);
  assert.equal(res.committedRow.netAmountCny, 59840);
  assert.deepEqual(res.rolledBackRow, res.originalRow);
  assert.equal(res.rolledBackRowSha256, res.originalRowSha256);
  assert.equal(res.auditVerify.valid, true);
  assert.equal(res.tamperedVerify.valid, false);

  console.log("=== Cookbook 03: Node.js 24 MCP HITL Discount Approver ===");
  console.log(`MCP Server: ${res.serverInfo.name}@${res.serverInfo.version}`);
  console.log(`Ticket: ${res.ticketId} | Risk: ${res.proposal.riskLevel} | paramsHash: ${res.proposal.paramsHash.slice(0, 16)}...`);
  console.log(`Self-Approval Blocked: ${res.selfApproveAttempt.data.code}`);
  console.log(`TOCTOU Tamper Blocked: ${res.toctouTamperAttempt.data.code} (SQLite discount stayed ${res.rowAfterTamperBlock.discountPct}%)`);
  console.log(`Committed SQLite Row: discount=${res.committedRow.discountPct}%, net=${res.committedRow.netAmountCny} CNY`);
  console.log(`Post-Rollback SQLite Row: discount=${res.rolledBackRow.discountPct}%, net=${res.rolledBackRow.netAmountCny} CNY (SHA-256 verified)`);
  console.log(
    JSON.stringify(
      {
        cookbook: "03-node-mcp-hitl-discount-approver",
        mcpServer: res.serverInfo.name,
        sqliteRowHashMatchesPreWrite: res.rolledBackRowSha256 === res.originalRowSha256,
        auditEntriesVerified: res.auditVerify.totalEntries,
        auditChainValid: res.auditVerify.valid,
        tamperDetected: res.tamperedVerify.valid === false,
        status: "PASS",
      },
      null,
      2
    )
  );
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
