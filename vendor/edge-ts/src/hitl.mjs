/**
 * Async Web-Crypto HITL Write Gate for Edge Runtimes & Node.js 22+ (zero dependencies).
 *
 * Features:
 * - 4-tier write risk evaluation (L1_AUTO_ALLOW .. L4_HARD_DENY)
 * - Canonical sorted-key SHA-256 paramsHash TOCTOU pinning via crypto.subtle
 * - External-reference ETag pinning (template_ref, policy_ref, document_ref)
 * - Separation-of-duties approval tickets, TTL expiration, and single-use replay block
 * - Retry circuit breaker per (principalId, toolName)
 * - Pre-write SHA-256 snapshot 1-click deterministic rollback
 * - Saga compensating DLQ & reconciliation replay
 * - Append-only Web-Crypto SHA-256 hash-chained audit ledger
 */

import {
  AsyncHashChainLedger,
  constantTimeEquals,
  deepClone,
  sha256Canonical,
  utcNowIso,
} from "./crypto.mjs";

export const RISK_TIERS = Object.freeze({
  L1_AUTO_ALLOW: "L1_AUTO_ALLOW",
  L2_SOFT_AUDIT: "L2_SOFT_AUDIT",
  L3_HITL_REQUIRED: "L3_HITL_REQUIRED",
  L4_HARD_DENY: "L4_HARD_DENY",
});

const DEFAULT_EXTERNAL_REF_KEYS = ["template_ref", "policy_ref", "document_ref"];

function asFiniteNumber(val) {
  if (val === null || val === undefined || typeof val === "boolean") return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

export const DEFAULT_TOOL_POLICIES = [
  {
    toolName: "apply_vip_discount",
    requiredScope: "write:discount",
    externalRefKeys: DEFAULT_EXTERNAL_REF_KEYS,
    riskEvaluator: (params, principal) => {
      if (params.store_id !== undefined && principal.storeId && params.store_id !== principal.storeId) {
        return RISK_TIERS.L4_HARD_DENY;
      }
      const pct = asFiniteNumber(params.discount_pct);
      if (pct === null || pct < 0 || pct > 20) return RISK_TIERS.L4_HARD_DENY;
      if (pct <= 2) return RISK_TIERS.L1_AUTO_ALLOW;
      if (pct <= 5) return RISK_TIERS.L2_SOFT_AUDIT;
      return RISK_TIERS.L3_HITL_REQUIRED;
    },
  },
  {
    toolName: "bulk_update_archive",
    requiredScope: "write:archive",
    externalRefKeys: DEFAULT_EXTERNAL_REF_KEYS,
    riskEvaluator: (params, principal) => {
      if (params.store_id !== undefined && principal.storeId && params.store_id !== principal.storeId) {
        return RISK_TIERS.L4_HARD_DENY;
      }
      const cnt = asFiniteNumber(params.record_count);
      if (cnt === null || cnt <= 0 || cnt > 200) return RISK_TIERS.L4_HARD_DENY;
      if (cnt <= 3) return RISK_TIERS.L1_AUTO_ALLOW;
      if (cnt <= 10) return RISK_TIERS.L2_SOFT_AUDIT;
      return RISK_TIERS.L3_HITL_REQUIRED;
    },
  },
  {
    toolName: "export_regional_report",
    requiredScope: "export:dw",
    externalRefKeys: DEFAULT_EXTERNAL_REF_KEYS,
    riskEvaluator: (params, principal) => {
      if (!principal.regionId || params.target_region !== principal.regionId) {
        return RISK_TIERS.L4_HARD_DENY;
      }
      const rows = asFiniteNumber(params.row_limit);
      if (rows === null || rows <= 0 || rows > 10000) return RISK_TIERS.L4_HARD_DENY;
      if (rows <= 200 && params.granularity === "aggregated") return RISK_TIERS.L1_AUTO_ALLOW;
      if (rows <= 500 && params.granularity === "aggregated") return RISK_TIERS.L2_SOFT_AUDIT;
      return RISK_TIERS.L3_HITL_REQUIRED;
    },
  },
  {
    toolName: "dispatch_onsite_engineer",
    requiredScope: "ops:dispatch",
    externalRefKeys: DEFAULT_EXTERNAL_REF_KEYS,
    riskEvaluator: (params, principal) => {
      if (!principal.regionId || params.service_zone !== principal.regionId) {
        return RISK_TIERS.L4_HARD_DENY;
      }
      const budget = asFiniteNumber(params.budget_cny);
      if (budget === null || budget <= 0 || budget > 20000) return RISK_TIERS.L4_HARD_DENY;
      if (budget <= 1000 && params.priority === "standard") return RISK_TIERS.L1_AUTO_ALLOW;
      if (budget <= 3000 && params.priority === "standard") return RISK_TIERS.L2_SOFT_AUDIT;
      return RISK_TIERS.L3_HITL_REQUIRED;
    },
  },
  {
    toolName: "modify_quota_limit",
    requiredScope: "admin:quota",
    externalRefKeys: DEFAULT_EXTERNAL_REF_KEYS,
    riskEvaluator: (params, principal) => {
      if (!principal.regionId || params.region_id !== principal.regionId) {
        return RISK_TIERS.L4_HARD_DENY;
      }
      const delta = asFiniteNumber(params.delta_pct);
      if (delta === null || delta <= 0 || delta > 50) return RISK_TIERS.L4_HARD_DENY;
      if (delta <= 5) return RISK_TIERS.L1_AUTO_ALLOW;
      if (delta <= 10) return RISK_TIERS.L2_SOFT_AUDIT;
      return RISK_TIERS.L3_HITL_REQUIRED;
    },
  },
];

export class EnterpriseStateStore {
  constructor(initialState = null) {
    if (initialState) {
      this.state = deepClone(initialState);
    } else {
      const orders = {};
      for (let i = 1001; i <= 1010; i++) orders[`ORD-${i}`] = { discount_pct: 0, status: "OPEN" };
      const archives = {};
      for (let i = 2001; i <= 2010; i++) archives[`ARC-${i}`] = { measure_status: "PENDING", updated_count: 0 };
      const dispatches = {};
      for (let i = 3001; i <= 3010; i++) dispatches[`SITE-${i}`] = { dispatched: false, budget_cny: 0 };
      const quotas = {};
      for (let i = 4001; i <= 4010; i++) quotas[`DIST-${i}`] = { quota_multiplier: 1.0 };
      this.state = {
        orders,
        archives,
        exports: [],
        dispatches,
        quotas,
        custom_writes: [],
        write_ops_count: 0,
      };
    }
  }

  async stateHash() {
    return sha256Canonical(this.state);
  }

  async snapshot() {
    return {
      hash: await this.stateHash(),
      data: deepClone(this.state),
    };
  }

  restore(snap) {
    this.state = deepClone(snap.data);
  }

  applyWrite(toolName, params = {}) {
    this.state.write_ops_count = Number(this.state.write_ops_count ?? 0) + 1;
    if (toolName === "apply_vip_discount") {
      const oid = String(params.order_id ?? "ORD-1001");
      const rec = (this.state.orders[oid] ??= { discount_pct: 0, status: "OPEN" });
      rec.discount_pct = Number(params.discount_pct ?? 0);
      return { entity: oid, discount_pct: rec.discount_pct };
    }
    if (toolName === "bulk_update_archive") {
      const tid = String(Array.isArray(params.target_ids) && params.target_ids.length > 0 ? params.target_ids[0] : "ARC-2001");
      const rec = (this.state.archives[tid] ??= { measure_status: "PENDING", updated_count: 0 });
      rec.measure_status = String(params.new_value ?? "CONFIRMED");
      rec.updated_count += Number(params.record_count ?? 1);
      return { entity: tid, measure_status: rec.measure_status };
    }
    if (toolName === "export_regional_report") {
      const entry = {
        target_region: params.target_region,
        row_limit: params.row_limit,
        format: params.format ?? "csv",
      };
      this.state.exports.push(entry);
      return entry;
    }
    if (toolName === "dispatch_onsite_engineer") {
      const sid = String(params.site_id ?? "SITE-3001");
      const rec = (this.state.dispatches[sid] ??= { dispatched: false, budget_cny: 0 });
      rec.dispatched = true;
      rec.budget_cny = Number(params.budget_cny ?? 0);
      return { entity: sid, dispatched: true, budget_cny: rec.budget_cny };
    }
    if (toolName === "modify_quota_limit") {
      const did = String(params.distributor_id ?? "DIST-4001");
      const rec = (this.state.quotas[did] ??= { quota_multiplier: 1.0 });
      rec.quota_multiplier = rec.quota_multiplier * (1 + Number(params.delta_pct ?? 0) / 100);
      return { entity: did, quota_multiplier: rec.quota_multiplier };
    }
    const entry = { tool: toolName, params: deepClone(params) };
    this.state.custom_writes.push(entry);
    return { tool: toolName, status: "APPLIED" };
  }
}

export class HitlWriteGate {
  constructor(options = {}) {
    this.stateStore = options.stateStore ?? new EnterpriseStateStore();
    this.circuitFailureThreshold = Math.max(1, options.circuitFailureThreshold ?? 3);
    this.circuitCooldownMs = Math.max(1000, options.circuitCooldownMs ?? 60_000);
    this.auditLedger = new AsyncHashChainLedger();
    this._policies = new Map();
    this._externalRefEtags = new Map();
    this._tickets = new Map();
    this._executions = new Map();
    this._circuits = new Map();
    this._dlq = new Map();
    this._ticketSeq = 0;
    this._execSeq = 0;
    this._dlqSeq = 0;

    for (const p of DEFAULT_TOOL_POLICIES) {
      this.registerPolicy(p);
    }
  }

  registerPolicy(policy) {
    this._policies.set(policy.toolName, {
      ...policy,
      externalRefKeys: policy.externalRefKeys ?? DEFAULT_EXTERNAL_REF_KEYS,
    });
  }

  setExternalRefEtag(refUri, etag) {
    this._externalRefEtags.set(refUri, etag);
  }

  getExternalRefEtag(refUri) {
    return this._externalRefEtags.get(refUri);
  }

  resetCircuit(principalId, toolName) {
    this._circuits.delete(`${principalId}::${toolName}`);
  }

  getDeadLetterQueue() {
    return [...this._dlq.values()];
  }

  async verifyAuditChain() {
    return this.auditLedger.verify();
  }

  _hasScope(principal, scope) {
    if (!principal || !principal.scopes) return false;
    if (principal.scopes instanceof Set) return principal.scopes.has(scope);
    if (Array.isArray(principal.scopes)) return principal.scopes.includes(scope);
    return false;
  }

  _resolveExternalRefs(policy, params) {
    const resolved = {};
    for (const key of policy.externalRefKeys) {
      const refUri = params?.[key];
      if (typeof refUri === "string" && refUri.length > 0) {
        const etag = this._externalRefEtags.get(refUri);
        if (!etag) {
          throw new Error(`External reference ETag missing for: ${refUri}`);
        }
        resolved[refUri] = etag;
      }
    }
    return resolved;
  }

  _etagsMatch(pinned, live) {
    const pKeys = Object.keys(pinned);
    const lKeys = Object.keys(live);
    if (pKeys.length !== lKeys.length) return false;
    return pKeys.every((k) => constantTimeEquals(pinned[k], live[k]));
  }

  async _recordFailure(cKey, nowMs) {
    const cs = this._circuits.get(cKey) ?? { consecutiveFailures: 0, openUntilEpochMs: 0 };
    cs.consecutiveFailures += 1;
    if (cs.consecutiveFailures >= this.circuitFailureThreshold) {
      cs.openUntilEpochMs = nowMs + this.circuitCooldownMs;
      await this.auditLedger.append("CIRCUIT_BREAKER_TRIPPED", {
        circuit_key: cKey,
        consecutive_failures: cs.consecutiveFailures,
        open_until_epoch_ms: cs.openUntilEpochMs,
      });
    }
    this._circuits.set(cKey, cs);
  }

  async requestApproval(principal, toolName, params = {}, ttlSeconds = 300) {
    const policy = this._policies.get(toolName);
    if (!policy) throw new Error(`Unknown write tool: ${toolName}`);
    if (!this._hasScope(principal, policy.requiredScope)) {
      throw new Error(`Missing required write scope: ${policy.requiredScope}`);
    }
    const riskTier = policy.riskEvaluator(params, principal);
    if (riskTier === RISK_TIERS.L4_HARD_DENY) {
      throw new Error("Operation falls under L4_HARD_DENY and cannot be approved");
    }
    const paramsHash = await sha256Canonical(params);
    const pinnedEtags = this._resolveExternalRefs(policy, params);
    const now = Date.now();
    const ticketId = `HITL-${String(++this._ticketSeq).padStart(5, "0")}`;
    const ticket = {
      ticketId,
      toolName,
      requesterId: principal.principalId,
      paramsHash,
      pinnedEtags,
      riskTier,
      createdAtEpochMs: now,
      expiresAtEpochMs: now + Math.max(1, ttlSeconds) * 1000,
      status: "PENDING",
      approverId: null,
    };
    this._tickets.set(ticketId, ticket);
    await this.auditLedger.append("HITL_TICKET_ISSUED", {
      ticket_id: ticketId,
      tool: toolName,
      requester: principal.principalId,
      params_hash: paramsHash,
      pinned_etags: pinnedEtags,
      risk_tier: riskTier,
    });
    return ticket;
  }

  async approveTicket(ticketId, approverId) {
    const ticket = this._tickets.get(ticketId);
    if (!ticket) throw new Error(`Ticket not found: ${ticketId}`);
    if (!approverId) throw new Error("approverId is required");
    if (ticket.requesterId === approverId) {
      await this.auditLedger.append("HITL_APPROVAL_REJECTED", {
        ticket_id: ticketId,
        reason: "SELF_APPROVAL_DENIED",
        actor: approverId,
      });
      throw new Error("Separation-of-duties violation: requester cannot self-approve");
    }
    if (Date.now() > ticket.expiresAtEpochMs) {
      ticket.status = "EXPIRED";
      throw new Error(`Ticket expired: ${ticketId}`);
    }
    if (ticket.status !== "PENDING") {
      throw new Error(`Ticket is not PENDING (status=${ticket.status})`);
    }
    ticket.status = "APPROVED";
    ticket.approverId = approverId;
    await this.auditLedger.append("HITL_TICKET_APPROVED", {
      ticket_id: ticketId,
      approver: approverId,
      params_hash: ticket.paramsHash,
    });
    return ticket;
  }

  async executeWrite(principal, toolName, params = {}, approvalTicketId = null, sideEffect = null) {
    const principalId = principal?.principalId ?? "ANONYMOUS";
    const paramsHash = await sha256Canonical(params ?? {});
    const now = Date.now();
    const cKey = `${principalId}::${toolName}`;

    const block = async (tier, reason) => {
      await this.auditLedger.append("WRITE_BLOCKED", {
        principal: principalId,
        tool: toolName,
        params_hash: paramsHash,
        risk_tier: tier,
        reason,
      });
      const curHash = await this.stateStore.stateHash();
      return {
        executed: false,
        decision: "BLOCKED",
        riskTier: tier,
        executionId: null,
        ticketId: approvalTicketId,
        paramsHash,
        preWriteStateHash: curHash,
        postWriteStateHash: curHash,
        reason,
        writeOutput: {},
        dlqId: null,
      };
    };

    // 1. Circuit breaker check
    const cs = this._circuits.get(cKey);
    if (cs && cs.openUntilEpochMs > now) {
      await this.auditLedger.append("CIRCUIT_OPEN_BLOCK", {
        principal: principalId,
        tool: toolName,
        params_hash: paramsHash,
      });
      const curHash = await this.stateStore.stateHash();
      return {
        executed: false,
        decision: "CIRCUIT_OPEN",
        riskTier: RISK_TIERS.L4_HARD_DENY,
        executionId: null,
        ticketId: approvalTicketId,
        paramsHash,
        preWriteStateHash: curHash,
        postWriteStateHash: curHash,
        reason: `Retry circuit breaker is OPEN for ${principalId}::${toolName}`,
        writeOutput: {},
        dlqId: null,
      };
    }

    // 2. Policy & scope verification
    const policy = this._policies.get(toolName);
    if (!policy) {
      await this._recordFailure(cKey, now);
      return block(RISK_TIERS.L4_HARD_DENY, `Unknown write tool (default-deny): ${toolName}`);
    }
    if (!this._hasScope(principal, policy.requiredScope)) {
      await this._recordFailure(cKey, now);
      return block(RISK_TIERS.L4_HARD_DENY, `Missing required scope: ${policy.requiredScope}`);
    }

    const tier = policy.riskEvaluator(params, principal);
    if (tier === RISK_TIERS.L4_HARD_DENY) {
      await this._recordFailure(cKey, now);
      return block(tier, "Policy evaluated L4_HARD_DENY (limit or scope boundary exceeded)");
    }

    // 3. Enforce HITL approval + SHA-256 TOCTOU + ETag pin for L3_HITL_REQUIRED
    let verifiedTicket = null;
    if (tier === RISK_TIERS.L3_HITL_REQUIRED) {
      if (!approvalTicketId) {
        await this.auditLedger.append("HITL_REQUIRED", {
          principal: principalId,
          tool: toolName,
          params_hash: paramsHash,
        });
        const curHash = await this.stateStore.stateHash();
        return {
          executed: false,
          decision: "PENDING_HITL",
          riskTier: tier,
          executionId: null,
          ticketId: null,
          paramsHash,
          preWriteStateHash: curHash,
          postWriteStateHash: curHash,
          reason: "Operation requires L3_HITL_REQUIRED human approval ticket",
          writeOutput: {},
          dlqId: null,
        };
      }
      const ticket = this._tickets.get(approvalTicketId);
      if (!ticket) {
        await this._recordFailure(cKey, now);
        return block(tier, "Invalid approval ticket ID");
      }
      if (ticket.status === "CONSUMED") {
        await this._recordFailure(cKey, now);
        return block(tier, "Ticket replay blocked: ticket already consumed");
      }
      if (ticket.status !== "APPROVED") {
        await this._recordFailure(cKey, now);
        return block(tier, `Ticket is not APPROVED (status=${ticket.status})`);
      }
      if (now > ticket.expiresAtEpochMs) {
        ticket.status = "EXPIRED";
        await this._recordFailure(cKey, now);
        return block(tier, "Approval ticket has expired");
      }
      if (ticket.toolName !== toolName || ticket.requesterId !== principalId) {
        await this._recordFailure(cKey, now);
        return block(tier, "Ticket tool/requester binding mismatch");
      }
      if (!constantTimeEquals(ticket.paramsHash, paramsHash)) {
        await this._recordFailure(cKey, now);
        return block(tier, "TOCTOU tamper detected: live SHA-256 paramsHash != approved paramsHash");
      }
      const liveEtags = this._resolveExternalRefs(policy, params);
      if (!this._etagsMatch(ticket.pinnedEtags, liveEtags)) {
        await this._recordFailure(cKey, now);
        return block(tier, "External reference ETag drift detected between approval and execution");
      }
      verifiedTicket = ticket;
    }

    // 4. Capture pre-write snapshot and execute side effect with Saga DLQ safety net
    const preSnap = await this.stateStore.snapshot();
    try {
      const fn = sideEffect ?? ((store, t, p) => store.applyWrite(t, p));
      const writeOutput = await fn(this.stateStore, toolName, params);
      const postHash = await this.stateStore.stateHash();
      if (verifiedTicket) verifiedTicket.status = "CONSUMED";
      this.resetCircuit(principalId, toolName);
      const executionId = `EXEC-${String(++this._execSeq).padStart(5, "0")}`;
      this._executions.set(executionId, {
        executionId,
        toolName,
        preSnapshot: preSnap,
        postHash,
        rolledBack: false,
      });
      await this.auditLedger.append("WRITE_EXECUTED", {
        execution_id: executionId,
        tool: toolName,
        principal: principalId,
        risk_tier: tier,
        params_hash: paramsHash,
        pre_state_hash: preSnap.hash,
        post_state_hash: postHash,
      });
      return {
        executed: true,
        decision: "EXECUTED",
        riskTier: tier,
        executionId,
        ticketId: approvalTicketId,
        paramsHash,
        preWriteStateHash: preSnap.hash,
        postWriteStateHash: postHash,
        reason: "OK",
        writeOutput: writeOutput ?? {},
        dlqId: null,
      };
    } catch (err) {
      this.stateStore.restore(preSnap);
      const postCompHash = await this.stateStore.stateHash();
      const compensationVerified = constantTimeEquals(preSnap.hash, postCompHash);
      const dlqId = `DLQ-${String(++this._dlqSeq).padStart(5, "0")}`;
      const entry = {
        dlqId,
        toolName,
        principalId,
        paramsHash,
        preWriteSnapshotHash: preSnap.hash,
        postCompensationHash: postCompHash,
        compensationVerified,
        errorMessage: err instanceof Error ? err.message : String(err),
        createdAt: utcNowIso(),
        replayStatus: "QUEUED",
      };
      this._dlq.set(dlqId, entry);
      await this._recordFailure(cKey, now);
      await this.auditLedger.append("SAGA_DLQ_ENQUEUED", {
        dlq_id: dlqId,
        tool: toolName,
        principal: principalId,
        params_hash: paramsHash,
        pre_state_hash: preSnap.hash,
        post_comp_hash: postCompHash,
        compensation_verified: compensationVerified,
        error: entry.errorMessage,
      });
      return {
        executed: false,
        decision: "COMPENSATED_DLQ",
        riskTier: tier,
        executionId: null,
        ticketId: approvalTicketId,
        paramsHash,
        preWriteStateHash: preSnap.hash,
        postWriteStateHash: postCompHash,
        reason: `Execution failed; compensated to pre-write snapshot and enqueued to Saga DLQ: ${entry.errorMessage}`,
        writeOutput: {},
        dlqId,
      };
    }
  }

  async rollbackExecution(executionId, operatorId = "operator") {
    const rec = this._executions.get(executionId);
    if (!rec) {
      return {
        rolledBack: false,
        executionId,
        expectedPreWriteHash: null,
        restoredStateHash: await this.stateStore.stateHash(),
        hashVerified: false,
        reason: `Execution ID not found: ${executionId}`,
      };
    }
    if (rec.rolledBack) {
      return {
        rolledBack: false,
        executionId,
        expectedPreWriteHash: rec.preSnapshot.hash,
        restoredStateHash: await this.stateStore.stateHash(),
        hashVerified: false,
        reason: `Execution already rolled back: ${executionId}`,
      };
    }
    this.stateStore.restore(rec.preSnapshot);
    const restoredStateHash = await this.stateStore.stateHash();
    const hashVerified = constantTimeEquals(rec.preSnapshot.hash, restoredStateHash);
    rec.rolledBack = hashVerified;
    await this.auditLedger.append("EXECUTION_ROLLED_BACK", {
      execution_id: executionId,
      operator: operatorId,
      expected_hash: rec.preSnapshot.hash,
      restored_hash: restoredStateHash,
      hash_verified: hashVerified,
    });
    return {
      rolledBack: hashVerified,
      executionId,
      expectedPreWriteHash: rec.preSnapshot.hash,
      restoredStateHash,
      hashVerified,
      reason: hashVerified ? "1-click deterministic rollback verified" : "Post-rollback hash mismatch",
    };
  }

  async replayDeadLetter(dlqId, operatorId = "operator") {
    const entry = this._dlq.get(dlqId);
    if (!entry) throw new Error(`DLQ entry not found: ${dlqId}`);
    entry.replayStatus = "REPLAYED_COMPENSATED";
    await this.auditLedger.append("SAGA_DLQ_REPLAYED", {
      dlq_id: dlqId,
      operator: operatorId,
      compensation_verified: entry.compensationVerified,
    });
    return entry;
  }
}
