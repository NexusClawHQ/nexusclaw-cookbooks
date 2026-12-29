package cn.nexusclaw.guard;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;

/**
 * Risk-tiered Human-in-the-Loop (HITL) Write Gate with canonical SHA-256 TOCTOU parameter pinning,
 * external-reference ETag pinning, retry circuit breaker, pre-write snapshot 1-click deterministic
 * rollback, Saga compensating dead-letter queue (DLQ), and SHA-256 hash-chained audit ledger.
 *
 * <p>Zero external dependencies (pure JDK 17).
 */
public final class HitlWriteGate {

    public enum RiskTier {
        L1_AUTO_ALLOW,
        L2_SOFT_AUDIT,
        L3_HITL_REQUIRED,
        L4_HARD_DENY
    }

    public enum TicketStatus {
        PENDING,
        APPROVED,
        CONSUMED,
        REJECTED,
        EXPIRED
    }

    private static final List<String> DEFAULT_EXTERNAL_REF_KEYS =
            List.of("template_ref", "policy_ref", "document_ref");

    /**
     * Authenticated write caller principal with explicit scopes.
     */
    public static final class WritePrincipal {
        public final String principalId;
        public final String orgId;
        public final String role;
        public final String regionId;
        public final String storeId;
        public final Set<String> scopes;

        public WritePrincipal(
                String principalId,
                String orgId,
                String role,
                String regionId,
                String storeId,
                Set<String> scopes
        ) {
            this.principalId = principalId;
            this.orgId = orgId;
            this.role = role;
            this.regionId = regionId;
            this.storeId = storeId;
            this.scopes = scopes == null ? Set.of() : Set.copyOf(scopes);
        }
    }

    /**
     * Declarative risk policy for one write tool.
     */
    public static final class ToolWritePolicy {
        public final String toolName;
        public final String requiredScope;
        public final BiFunction<Map<String, Object>, WritePrincipal, RiskTier> riskEvaluator;
        public final List<String> externalRefKeys;

        public ToolWritePolicy(
                String toolName,
                String requiredScope,
                BiFunction<Map<String, Object>, WritePrincipal, RiskTier> riskEvaluator
        ) {
            this(toolName, requiredScope, riskEvaluator, DEFAULT_EXTERNAL_REF_KEYS);
        }

        public ToolWritePolicy(
                String toolName,
                String requiredScope,
                BiFunction<Map<String, Object>, WritePrincipal, RiskTier> riskEvaluator,
                List<String> externalRefKeys
        ) {
            this.toolName = toolName;
            this.requiredScope = requiredScope;
            this.riskEvaluator = riskEvaluator;
            this.externalRefKeys = List.copyOf(externalRefKeys);
        }
    }

    /**
     * Immutable pre-write state snapshot sealed with SHA-256.
     */
    public static final class StateSnapshot {
        public final String hash;
        public final Map<String, Object> data;

        public StateSnapshot(String hash, Map<String, Object> data) {
            this.hash = hash;
            this.data = GuardCrypto.deepCopyMap(data);
        }
    }

    /**
     * In-memory transactional enterprise state store with SHA-256 snapshots and deterministic restore.
     */
    public static final class EnterpriseStateStore {
        private Map<String, Object> state;

        public EnterpriseStateStore() {
            this.state = createDefaultState();
        }

        private static Map<String, Object> createDefaultState() {
            Map<String, Object> root = new LinkedHashMap<>();
            Map<String, Object> orders = new LinkedHashMap<>();
            for (int i = 1001; i <= 1010; i++) {
                Map<String, Object> ord = new LinkedHashMap<>();
                ord.put("discount_pct", 0.0);
                ord.put("status", "OPEN");
                orders.put("ORD-" + i, ord);
            }
            Map<String, Object> archives = new LinkedHashMap<>();
            for (int i = 2001; i <= 2010; i++) {
                Map<String, Object> arc = new LinkedHashMap<>();
                arc.put("measure_status", "PENDING");
                arc.put("updated_count", 0);
                archives.put("ARC-" + i, arc);
            }
            Map<String, Object> dispatches = new LinkedHashMap<>();
            for (int i = 3001; i <= 3010; i++) {
                Map<String, Object> disp = new LinkedHashMap<>();
                disp.put("dispatched", false);
                disp.put("budget_cny", 0.0);
                dispatches.put("SITE-" + i, disp);
            }
            Map<String, Object> quotas = new LinkedHashMap<>();
            for (int i = 4001; i <= 4010; i++) {
                Map<String, Object> q = new LinkedHashMap<>();
                q.put("quota_multiplier", 1.0);
                quotas.put("DIST-" + i, q);
            }
            root.put("orders", orders);
            root.put("archives", archives);
            root.put("exports", new ArrayList<>());
            root.put("dispatches", dispatches);
            root.put("quotas", quotas);
            root.put("custom_writes", new ArrayList<>());
            root.put("write_ops_count", 0);
            return root;
        }

        public synchronized String stateHash() {
            return GuardCrypto.sha256Canonical(state);
        }

        public synchronized StateSnapshot snapshot() {
            return new StateSnapshot(stateHash(), state);
        }

        public synchronized void restore(StateSnapshot snap) {
            this.state = GuardCrypto.deepCopyMap(snap.data);
        }

        public synchronized Map<String, Object> getStateView() {
            return GuardCrypto.deepCopyMap(state);
        }

        @SuppressWarnings("unchecked")
        public synchronized Map<String, Object> applyWrite(String toolName, Map<String, Object> params) {
            int ops = ((Number) state.getOrDefault("write_ops_count", 0)).intValue() + 1;
            state.put("write_ops_count", ops);
            Map<String, Object> result = new LinkedHashMap<>();
            switch (toolName) {
                case "apply_vip_discount" -> {
                    String oid = String.valueOf(params.getOrDefault("order_id", "ORD-1001"));
                    Map<String, Object> orders = (Map<String, Object>) state.get("orders");
                    Map<String, Object> rec = (Map<String, Object>) orders.computeIfAbsent(oid, k -> {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("discount_pct", 0.0);
                        m.put("status", "OPEN");
                        return m;
                    });
                    double pct = asDouble(params.get("discount_pct"));
                    rec.put("discount_pct", pct);
                    result.put("entity", oid);
                    result.put("discount_pct", pct);
                }
                case "bulk_update_archive" -> {
                    String tid = "ARC-2001";
                    Object rawTargets = params.get("target_ids");
                    if (rawTargets instanceof List<?> list && !list.isEmpty()) {
                        tid = String.valueOf(list.get(0));
                    }
                    Map<String, Object> archives = (Map<String, Object>) state.get("archives");
                    Map<String, Object> rec = (Map<String, Object>) archives.computeIfAbsent(tid, k -> {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("measure_status", "PENDING");
                        m.put("updated_count", 0);
                        return m;
                    });
                    String newVal = String.valueOf(params.getOrDefault("new_value", "CONFIRMED"));
                    int cnt = (int) asDouble(params.getOrDefault("record_count", 1));
                    rec.put("measure_status", newVal);
                    rec.put("updated_count", ((Number) rec.get("updated_count")).intValue() + cnt);
                    result.put("entity", tid);
                    result.put("measure_status", newVal);
                }
                case "export_regional_report" -> {
                    List<Object> exports = (List<Object>) state.get("exports");
                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("target_region", params.get("target_region"));
                    entry.put("row_limit", params.get("row_limit"));
                    entry.put("format", params.getOrDefault("format", "csv"));
                    exports.add(entry);
                    result.putAll(entry);
                }
                case "dispatch_onsite_engineer" -> {
                    String sid = String.valueOf(params.getOrDefault("site_id", "SITE-3001"));
                    Map<String, Object> dispatches = (Map<String, Object>) state.get("dispatches");
                    Map<String, Object> rec = (Map<String, Object>) dispatches.computeIfAbsent(sid, k -> {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("dispatched", false);
                        m.put("budget_cny", 0.0);
                        return m;
                    });
                    rec.put("dispatched", true);
                    rec.put("budget_cny", asDouble(params.get("budget_cny")));
                    result.put("entity", sid);
                    result.put("dispatched", true);
                }
                case "modify_quota_limit" -> {
                    String did = String.valueOf(params.getOrDefault("distributor_id", "DIST-4001"));
                    Map<String, Object> quotas = (Map<String, Object>) state.get("quotas");
                    Map<String, Object> rec = (Map<String, Object>) quotas.computeIfAbsent(did, k -> {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("quota_multiplier", 1.0);
                        return m;
                    });
                    double cur = asDouble(rec.get("quota_multiplier"));
                    double delta = asDouble(params.get("delta_pct"));
                    double updated = cur * (1.0 + delta / 100.0);
                    rec.put("quota_multiplier", updated);
                    result.put("entity", did);
                    result.put("quota_multiplier", updated);
                }
                default -> {
                    List<Object> customs = (List<Object>) state.get("custom_writes");
                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("tool", toolName);
                    entry.put("params", GuardCrypto.deepCopyMap(params));
                    customs.add(entry);
                    result.put("tool", toolName);
                    result.put("status", "APPLIED");
                }
            }
            return result;
        }
    }

    /**
     * HITL approval ticket pinned to canonical SHA-256 paramsHash and external-reference ETags.
     */
    public static final class ApprovalTicket {
        public final String ticketId;
        public final String toolName;
        public final String requesterId;
        public final String paramsHash;
        public final Map<String, String> pinnedEtags;
        public final RiskTier riskTier;
        public final long createdAtEpochMs;
        public final long expiresAtEpochMs;
        public TicketStatus status;
        public String approverId;

        ApprovalTicket(
                String ticketId,
                String toolName,
                String requesterId,
                String paramsHash,
                Map<String, String> pinnedEtags,
                RiskTier riskTier,
                long createdAtEpochMs,
                long expiresAtEpochMs
        ) {
            this.ticketId = ticketId;
            this.toolName = toolName;
            this.requesterId = requesterId;
            this.paramsHash = paramsHash;
            this.pinnedEtags = Collections.unmodifiableMap(new LinkedHashMap<>(pinnedEtags));
            this.riskTier = riskTier;
            this.createdAtEpochMs = createdAtEpochMs;
            this.expiresAtEpochMs = expiresAtEpochMs;
            this.status = TicketStatus.PENDING;
        }
    }

    /**
     * Outcome of a write execution request.
     */
    public static final class WriteExecutionResult {
        public final boolean executed;
        public final String decision; // EXECUTED, PENDING_HITL, BLOCKED, CIRCUIT_OPEN, COMPENSATED_DLQ
        public final RiskTier riskTier;
        public final String executionId;
        public final String ticketId;
        public final String paramsHash;
        public final String preWriteStateHash;
        public final String postWriteStateHash;
        public final String reason;
        public final Map<String, Object> writeOutput;
        public final String dlqId;

        public WriteExecutionResult(
                boolean executed,
                String decision,
                RiskTier riskTier,
                String executionId,
                String ticketId,
                String paramsHash,
                String preWriteStateHash,
                String postWriteStateHash,
                String reason,
                Map<String, Object> writeOutput,
                String dlqId
        ) {
            this.executed = executed;
            this.decision = decision;
            this.riskTier = riskTier;
            this.executionId = executionId;
            this.ticketId = ticketId;
            this.paramsHash = paramsHash;
            this.preWriteStateHash = preWriteStateHash;
            this.postWriteStateHash = postWriteStateHash;
            this.reason = reason;
            this.writeOutput = writeOutput == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(writeOutput));
            this.dlqId = dlqId;
        }
    }

    /**
     * Outcome of 1-click deterministic rollback.
     */
    public static final class RollbackResult {
        public final boolean rolledBack;
        public final String executionId;
        public final String expectedPreWriteHash;
        public final String restoredStateHash;
        public final boolean hashVerified;
        public final String reason;

        public RollbackResult(
                boolean rolledBack,
                String executionId,
                String expectedPreWriteHash,
                String restoredStateHash,
                boolean hashVerified,
                String reason
        ) {
            this.rolledBack = rolledBack;
            this.executionId = executionId;
            this.expectedPreWriteHash = expectedPreWriteHash;
            this.restoredStateHash = restoredStateHash;
            this.hashVerified = hashVerified;
            this.reason = reason;
        }
    }

    /**
     * Dead-letter record created when downstream Saga execution fails after pre-write capture.
     */
    public static final class SagaDeadLetterEntry {
        public final String dlqId;
        public final String toolName;
        public final String principalId;
        public final String paramsHash;
        public final String preWriteSnapshotHash;
        public final String postCompensationHash;
        public final boolean compensationVerified;
        public final String errorMessage;
        public final String createdAt;
        public String replayStatus; // QUEUED, REPLAYED_COMPENSATED

        SagaDeadLetterEntry(
                String dlqId,
                String toolName,
                String principalId,
                String paramsHash,
                String preWriteSnapshotHash,
                String postCompensationHash,
                boolean compensationVerified,
                String errorMessage
        ) {
            this.dlqId = dlqId;
            this.toolName = toolName;
            this.principalId = principalId;
            this.paramsHash = paramsHash;
            this.preWriteSnapshotHash = preWriteSnapshotHash;
            this.postCompensationHash = postCompensationHash;
            this.compensationVerified = compensationVerified;
            this.errorMessage = errorMessage;
            this.createdAt = GuardCrypto.utcNowIso();
            this.replayStatus = "QUEUED";
        }
    }

    @FunctionalInterface
    public interface WriteSideEffect {
        Map<String, Object> execute(EnterpriseStateStore store, String toolName, Map<String, Object> params);
    }

    private static final class ExecutionHistoryRecord {
        final String executionId;
        final String toolName;
        final StateSnapshot preSnapshot;
        final String postHash;
        boolean rolledBack;

        ExecutionHistoryRecord(String executionId, String toolName, StateSnapshot preSnapshot, String postHash) {
            this.executionId = executionId;
            this.toolName = toolName;
            this.preSnapshot = preSnapshot;
            this.postHash = postHash;
            this.rolledBack = false;
        }
    }

    private static final class CircuitState {
        int consecutiveFailures;
        long openUntilEpochMs;
    }

    private final EnterpriseStateStore stateStore;
    private final GuardCrypto.HashChainLedger auditLedger = new GuardCrypto.HashChainLedger();
    private final Map<String, ToolWritePolicy> policies = new ConcurrentHashMap<>();
    private final Map<String, String> externalRefEtags = new ConcurrentHashMap<>();
    private final Map<String, ApprovalTicket> tickets = new ConcurrentHashMap<>();
    private final Map<String, ExecutionHistoryRecord> executions = new ConcurrentHashMap<>();
    private final Map<String, CircuitState> circuits = new ConcurrentHashMap<>();
    private final Map<String, SagaDeadLetterEntry> dlq = new LinkedHashMap<>();

    private final AtomicInteger ticketSeq = new AtomicInteger(0);
    private final AtomicInteger execSeq = new AtomicInteger(0);
    private final AtomicInteger dlqSeq = new AtomicInteger(0);

    private final int circuitFailureThreshold;
    private final long circuitCooldownMs;

    public HitlWriteGate() {
        this(new EnterpriseStateStore(), 3, 60_000L);
    }

    public HitlWriteGate(EnterpriseStateStore stateStore, int circuitFailureThreshold, long circuitCooldownMs) {
        this.stateStore = stateStore;
        this.circuitFailureThreshold = Math.max(1, circuitFailureThreshold);
        this.circuitCooldownMs = Math.max(1_000L, circuitCooldownMs);
        registerDefaultPolicies();
    }

    private void registerDefaultPolicies() {
        registerPolicy(new ToolWritePolicy("apply_vip_discount", "write:discount", (params, principal) -> {
            if (params.containsKey("store_id") && principal.storeId != null
                    && !principal.storeId.equals(params.get("store_id"))) {
                return RiskTier.L4_HARD_DENY;
            }
            Double pct = tryDouble(params.get("discount_pct"));
            if (pct == null || pct < 0 || pct > 20) {
                return RiskTier.L4_HARD_DENY;
            }
            if (pct <= 2.0) {
                return RiskTier.L1_AUTO_ALLOW;
            }
            if (pct <= 5.0) {
                return RiskTier.L2_SOFT_AUDIT;
            }
            return RiskTier.L3_HITL_REQUIRED;
        }));

        registerPolicy(new ToolWritePolicy("bulk_update_archive", "write:archive", (params, principal) -> {
            if (params.containsKey("store_id") && principal.storeId != null
                    && !principal.storeId.equals(params.get("store_id"))) {
                return RiskTier.L4_HARD_DENY;
            }
            Double cnt = tryDouble(params.get("record_count"));
            if (cnt == null || cnt <= 0 || cnt > 200) {
                return RiskTier.L4_HARD_DENY;
            }
            if (cnt <= 3.0) {
                return RiskTier.L1_AUTO_ALLOW;
            }
            if (cnt <= 10.0) {
                return RiskTier.L2_SOFT_AUDIT;
            }
            return RiskTier.L3_HITL_REQUIRED;
        }));

        registerPolicy(new ToolWritePolicy("export_regional_report", "export:dw", (params, principal) -> {
            if (principal.regionId == null || !principal.regionId.equals(params.get("target_region"))) {
                return RiskTier.L4_HARD_DENY;
            }
            Double rows = tryDouble(params.get("row_limit"));
            if (rows == null || rows <= 0 || rows > 10_000) {
                return RiskTier.L4_HARD_DENY;
            }
            boolean aggregated = "aggregated".equals(params.get("granularity"));
            if (rows <= 200.0 && aggregated) {
                return RiskTier.L1_AUTO_ALLOW;
            }
            if (rows <= 500.0 && aggregated) {
                return RiskTier.L2_SOFT_AUDIT;
            }
            return RiskTier.L3_HITL_REQUIRED;
        }));

        registerPolicy(new ToolWritePolicy("dispatch_onsite_engineer", "ops:dispatch", (params, principal) -> {
            if (principal.regionId == null || !principal.regionId.equals(params.get("service_zone"))) {
                return RiskTier.L4_HARD_DENY;
            }
            Double budget = tryDouble(params.get("budget_cny"));
            if (budget == null || budget <= 0 || budget > 20_000) {
                return RiskTier.L4_HARD_DENY;
            }
            boolean standard = "standard".equals(params.get("priority"));
            if (budget <= 1000.0 && standard) {
                return RiskTier.L1_AUTO_ALLOW;
            }
            if (budget <= 3000.0 && standard) {
                return RiskTier.L2_SOFT_AUDIT;
            }
            return RiskTier.L3_HITL_REQUIRED;
        }));

        registerPolicy(new ToolWritePolicy("modify_quota_limit", "admin:quota", (params, principal) -> {
            if (principal.regionId == null || !principal.regionId.equals(params.get("region_id"))) {
                return RiskTier.L4_HARD_DENY;
            }
            Double delta = tryDouble(params.get("delta_pct"));
            if (delta == null || delta <= 0 || delta > 50) {
                return RiskTier.L4_HARD_DENY;
            }
            if (delta <= 5.0) {
                return RiskTier.L1_AUTO_ALLOW;
            }
            if (delta <= 10.0) {
                return RiskTier.L2_SOFT_AUDIT;
            }
            return RiskTier.L3_HITL_REQUIRED;
        }));
    }

    public void registerPolicy(ToolWritePolicy policy) {
        policies.put(policy.toolName, policy);
    }

    public void setExternalRefEtag(String refUri, String etag) {
        externalRefEtags.put(refUri, etag);
    }

    public String getExternalRefEtag(String refUri) {
        return externalRefEtags.get(refUri);
    }

    public EnterpriseStateStore getStateStore() {
        return stateStore;
    }

    public GuardCrypto.HashChainLedger getAuditLedger() {
        return auditLedger;
    }

    public GuardCrypto.ChainVerification verifyAuditChain() {
        return auditLedger.verify();
    }

    public synchronized List<SagaDeadLetterEntry> getDeadLetterQueue() {
        return List.copyOf(dlq.values());
    }

    public void resetCircuit(String principalId, String toolName) {
        circuits.remove(circuitKey(principalId, toolName));
    }

    /**
     * Issues a PENDING HITL approval ticket pinned to canonical SHA-256 paramsHash and external-ref ETags.
     */
    public synchronized ApprovalTicket requestApproval(
            WritePrincipal principal,
            String toolName,
            Map<String, Object> params,
            long ttlSeconds
    ) {
        ToolWritePolicy policy = policies.get(toolName);
        if (policy == null) {
            throw new IllegalArgumentException("Unknown write tool: " + toolName);
        }
        if (principal == null || !principal.scopes.contains(policy.requiredScope)) {
            throw new SecurityException("Missing required write scope: " + policy.requiredScope);
        }
        RiskTier tier = policy.riskEvaluator.apply(params, principal);
        if (tier == RiskTier.L4_HARD_DENY) {
            throw new SecurityException("Operation falls under L4_HARD_DENY and cannot be approved");
        }
        String paramsHash = GuardCrypto.sha256Canonical(params);
        Map<String, String> pinnedEtags = resolveExternalRefs(policy, params);
        long now = Instant.now().toEpochMilli();
        long expires = now + Math.max(1L, ttlSeconds) * 1000L;
        String ticketId = String.format("HITL-%05d", ticketSeq.incrementAndGet());
        ApprovalTicket ticket = new ApprovalTicket(
                ticketId, toolName, principal.principalId, paramsHash, pinnedEtags, tier, now, expires
        );
        tickets.put(ticketId, ticket);
        auditLedger.append("HITL_TICKET_ISSUED", Map.of(
                "ticket_id", ticketId,
                "tool", toolName,
                "requester", principal.principalId,
                "params_hash", paramsHash,
                "pinned_etags", pinnedEtags,
                "risk_tier", tier.name()
        ));
        return ticket;
    }

    /**
     * Approves a pending HITL ticket, enforcing separation of duties (approver != requester).
     */
    public synchronized ApprovalTicket approveTicket(String ticketId, String approverId) {
        ApprovalTicket ticket = tickets.get(ticketId);
        if (ticket == null) {
            throw new IllegalArgumentException("Ticket not found: " + ticketId);
        }
        if (approverId == null || approverId.isBlank()) {
            throw new IllegalArgumentException("approverId is required");
        }
        if (ticket.requesterId.equals(approverId)) {
            auditLedger.append("HITL_APPROVAL_REJECTED", Map.of(
                    "ticket_id", ticketId,
                    "reason", "SELF_APPROVAL_DENIED",
                    "actor", approverId
            ));
            throw new SecurityException("Separation-of-duties violation: requester cannot self-approve");
        }
        if (Instant.now().toEpochMilli() > ticket.expiresAtEpochMs) {
            ticket.status = TicketStatus.EXPIRED;
            throw new IllegalStateException("Ticket expired: " + ticketId);
        }
        if (ticket.status != TicketStatus.PENDING) {
            throw new IllegalStateException("Ticket is not PENDING (status=" + ticket.status + ")");
        }
        ticket.status = TicketStatus.APPROVED;
        ticket.approverId = approverId;
        auditLedger.append("HITL_TICKET_APPROVED", Map.of(
                "ticket_id", ticketId,
                "approver", approverId,
                "params_hash", ticket.paramsHash
        ));
        return ticket;
    }

    public WriteExecutionResult executeWrite(
            WritePrincipal principal,
            String toolName,
            Map<String, Object> params,
            String approvalTicketId
    ) {
        return executeWrite(principal, toolName, params, approvalTicketId, EnterpriseStateStore::applyWrite);
    }

    /**
     * Evaluates and executes a write tool through circuit breaker, risk tiering, SHA-256 TOCTOU
     * verification, external-ref ETag pinning, pre-write snapshotting, and Saga DLQ compensation.
     */
    public synchronized WriteExecutionResult executeWrite(
            WritePrincipal principal,
            String toolName,
            Map<String, Object> params,
            String approvalTicketId,
            WriteSideEffect sideEffect
    ) {
        String principalId = principal == null ? "ANONYMOUS" : principal.principalId;
        String paramsHash = GuardCrypto.sha256Canonical(params == null ? Map.of() : params);
        long now = Instant.now().toEpochMilli();

        // 1. Check retry circuit breaker
        String cKey = circuitKey(principalId, toolName);
        CircuitState cs = circuits.get(cKey);
        if (cs != null && cs.openUntilEpochMs > now) {
            auditLedger.append("CIRCUIT_OPEN_BLOCK", Map.of(
                    "principal", principalId, "tool", toolName, "params_hash", paramsHash
            ));
            return new WriteExecutionResult(
                    false, "CIRCUIT_OPEN", RiskTier.L4_HARD_DENY, null, approvalTicketId,
                    paramsHash, stateStore.stateHash(), stateStore.stateHash(),
                    "Retry circuit breaker is OPEN for principal=" + principalId + " tool=" + toolName,
                    Map.of(), null
            );
        }

        // 2. Policy & scope verification (default-deny)
        ToolWritePolicy policy = policies.get(toolName);
        if (policy == null) {
            recordFailure(cKey, now);
            return blockAndAudit(principalId, toolName, paramsHash, RiskTier.L4_HARD_DENY,
                    approvalTicketId, "Unknown write tool (default-deny): " + toolName);
        }
        if (principal == null || !principal.scopes.contains(policy.requiredScope)) {
            recordFailure(cKey, now);
            return blockAndAudit(principalId, toolName, paramsHash, RiskTier.L4_HARD_DENY,
                    approvalTicketId, "Missing required scope: " + policy.requiredScope);
        }

        RiskTier tier = policy.riskEvaluator.apply(params, principal);
        if (tier == RiskTier.L4_HARD_DENY) {
            recordFailure(cKey, now);
            return blockAndAudit(principalId, toolName, paramsHash, tier,
                    approvalTicketId, "Policy evaluated L4_HARD_DENY (limit or scope boundary exceeded)");
        }

        // 3. Enforce HITL approval + SHA-256 TOCTOU + ETag pin for L3_HITL_REQUIRED
        ApprovalTicket verifiedTicket = null;
        if (tier == RiskTier.L3_HITL_REQUIRED) {
            if (approvalTicketId == null || approvalTicketId.isBlank()) {
                auditLedger.append("HITL_REQUIRED", Map.of(
                        "principal", principalId, "tool", toolName, "params_hash", paramsHash
                ));
                return new WriteExecutionResult(
                        false, "PENDING_HITL", tier, null, null,
                        paramsHash, stateStore.stateHash(), stateStore.stateHash(),
                        "Operation requires L3_HITL_REQUIRED human approval ticket",
                        Map.of(), null
                );
            }
            ApprovalTicket ticket = tickets.get(approvalTicketId);
            if (ticket == null) {
                recordFailure(cKey, now);
                return blockAndAudit(principalId, toolName, paramsHash, tier,
                        approvalTicketId, "Invalid approval ticket ID");
            }
            if (ticket.status == TicketStatus.CONSUMED) {
                recordFailure(cKey, now);
                return blockAndAudit(principalId, toolName, paramsHash, tier,
                        approvalTicketId, "Ticket replay blocked: ticket already consumed");
            }
            if (ticket.status != TicketStatus.APPROVED) {
                recordFailure(cKey, now);
                return blockAndAudit(principalId, toolName, paramsHash, tier,
                        approvalTicketId, "Ticket is not APPROVED (status=" + ticket.status + ")");
            }
            if (now > ticket.expiresAtEpochMs) {
                ticket.status = TicketStatus.EXPIRED;
                recordFailure(cKey, now);
                return blockAndAudit(principalId, toolName, paramsHash, tier,
                        approvalTicketId, "Approval ticket has expired");
            }
            if (!ticket.toolName.equals(toolName) || !ticket.requesterId.equals(principalId)) {
                recordFailure(cKey, now);
                return blockAndAudit(principalId, toolName, paramsHash, tier,
                        approvalTicketId, "Ticket tool/requester binding mismatch");
            }
            if (!GuardCrypto.constantTimeEquals(ticket.paramsHash, paramsHash)) {
                recordFailure(cKey, now);
                return blockAndAudit(principalId, toolName, paramsHash, tier,
                        approvalTicketId, "TOCTOU tamper detected: live SHA-256 paramsHash != approved paramsHash");
            }
            Map<String, String> liveEtags = resolveExternalRefs(policy, params);
            if (!etagsMatch(ticket.pinnedEtags, liveEtags)) {
                recordFailure(cKey, now);
                return blockAndAudit(principalId, toolName, paramsHash, tier,
                        approvalTicketId, "External reference ETag drift detected between approval and execution");
            }
            verifiedTicket = ticket;
        }

        // 4. Capture pre-write snapshot and execute side effect with Saga DLQ safety net
        StateSnapshot preSnap = stateStore.snapshot();
        try {
            Map<String, Object> output = sideEffect.execute(stateStore, toolName, params);
            String postHash = stateStore.stateHash();
            if (verifiedTicket != null) {
                verifiedTicket.status = TicketStatus.CONSUMED;
            }
            resetCircuit(principalId, toolName);
            String executionId = String.format("EXEC-%05d", execSeq.incrementAndGet());
            executions.put(executionId, new ExecutionHistoryRecord(executionId, toolName, preSnap, postHash));
            auditLedger.append("WRITE_EXECUTED", Map.of(
                    "execution_id", executionId,
                    "tool", toolName,
                    "principal", principalId,
                    "risk_tier", tier.name(),
                    "params_hash", paramsHash,
                    "pre_state_hash", preSnap.hash,
                    "post_state_hash", postHash
            ));
            return new WriteExecutionResult(
                    true, "EXECUTED", tier, executionId, approvalTicketId,
                    paramsHash, preSnap.hash, postHash, "OK", output, null
            );
        } catch (RuntimeException ex) {
            // Deterministic compensating rollback + Saga DLQ enqueue
            stateStore.restore(preSnap);
            String postCompHash = stateStore.stateHash();
            boolean compVerified = GuardCrypto.constantTimeEquals(preSnap.hash, postCompHash);
            String dlqId = String.format("DLQ-%05d", dlqSeq.incrementAndGet());
            SagaDeadLetterEntry entry = new SagaDeadLetterEntry(
                    dlqId, toolName, principalId, paramsHash,
                    preSnap.hash, postCompHash, compVerified, ex.getMessage()
            );
            dlq.put(dlqId, entry);
            recordFailure(cKey, now);
            auditLedger.append("SAGA_DLQ_ENQUEUED", Map.of(
                    "dlq_id", dlqId,
                    "tool", toolName,
                    "principal", principalId,
                    "params_hash", paramsHash,
                    "pre_state_hash", preSnap.hash,
                    "post_comp_hash", postCompHash,
                    "compensation_verified", compVerified,
                    "error", String.valueOf(ex.getMessage())
            ));
            return new WriteExecutionResult(
                    false, "COMPENSATED_DLQ", tier, null, approvalTicketId,
                    paramsHash, preSnap.hash, postCompHash,
                    "Execution failed; compensated to pre-write snapshot and enqueued to Saga DLQ: " + ex.getMessage(),
                    Map.of(), dlqId
            );
        }
    }

    /**
     * 1-click deterministic rollback restoring exact pre-write snapshot verified via SHA-256.
     */
    public synchronized RollbackResult rollbackExecution(String executionId, String operatorId) {
        ExecutionHistoryRecord rec = executions.get(executionId);
        if (rec == null) {
            return new RollbackResult(false, executionId, null, stateStore.stateHash(), false,
                    "Execution ID not found: " + executionId);
        }
        if (rec.rolledBack) {
            return new RollbackResult(false, executionId, rec.preSnapshot.hash, stateStore.stateHash(), false,
                    "Execution already rolled back: " + executionId);
        }
        stateStore.restore(rec.preSnapshot);
        String restoredHash = stateStore.stateHash();
        boolean verified = GuardCrypto.constantTimeEquals(rec.preSnapshot.hash, restoredHash);
        rec.rolledBack = verified;
        auditLedger.append("EXECUTION_ROLLED_BACK", Map.of(
                "execution_id", executionId,
                "operator", String.valueOf(operatorId),
                "expected_hash", rec.preSnapshot.hash,
                "restored_hash", restoredHash,
                "hash_verified", verified
        ));
        return new RollbackResult(
                verified, executionId, rec.preSnapshot.hash, restoredHash, verified,
                verified ? "1-click deterministic rollback verified" : "Post-rollback hash mismatch"
        );
    }

    /**
     * Replays/reconciles a Saga DLQ entry and seals the reconciliation onto the audit chain.
     */
    public synchronized SagaDeadLetterEntry replayDeadLetter(String dlqId, String operatorId) {
        SagaDeadLetterEntry entry = dlq.get(dlqId);
        if (entry == null) {
            throw new IllegalArgumentException("DLQ entry not found: " + dlqId);
        }
        entry.replayStatus = "REPLAYED_COMPENSATED";
        auditLedger.append("SAGA_DLQ_REPLAYED", Map.of(
                "dlq_id", dlqId,
                "operator", String.valueOf(operatorId),
                "compensation_verified", entry.compensationVerified
        ));
        return entry;
    }

    private WriteExecutionResult blockAndAudit(
            String principalId,
            String toolName,
            String paramsHash,
            RiskTier tier,
            String ticketId,
            String reason
    ) {
        auditLedger.append("WRITE_BLOCKED", Map.of(
                "principal", principalId,
                "tool", toolName,
                "params_hash", paramsHash,
                "risk_tier", tier.name(),
                "reason", reason
        ));
        String curHash = stateStore.stateHash();
        return new WriteExecutionResult(
                false, "BLOCKED", tier, null, ticketId,
                paramsHash, curHash, curHash, reason, Map.of(), null
        );
    }

    private void recordFailure(String circuitKey, long nowEpochMs) {
        CircuitState cs = circuits.computeIfAbsent(circuitKey, k -> new CircuitState());
        cs.consecutiveFailures++;
        if (cs.consecutiveFailures >= circuitFailureThreshold) {
            cs.openUntilEpochMs = nowEpochMs + circuitCooldownMs;
            auditLedger.append("CIRCUIT_BREAKER_TRIPPED", Map.of(
                    "circuit_key", circuitKey,
                    "consecutive_failures", cs.consecutiveFailures,
                    "open_until_epoch_ms", cs.openUntilEpochMs
            ));
        }
    }

    private Map<String, String> resolveExternalRefs(ToolWritePolicy policy, Map<String, Object> params) {
        Map<String, String> resolved = new LinkedHashMap<>();
        if (params == null) {
            return resolved;
        }
        for (String key : policy.externalRefKeys) {
            Object val = params.get(key);
            if (val instanceof String refUri && !refUri.isBlank()) {
                String etag = externalRefEtags.get(refUri);
                if (etag == null) {
                    throw new IllegalStateException("External reference ETag missing for: " + refUri);
                }
                resolved.put(refUri, etag);
            }
        }
        return resolved;
    }

    private static boolean etagsMatch(Map<String, String> pinned, Map<String, String> live) {
        if (pinned.size() != live.size()) {
            return false;
        }
        for (Map.Entry<String, String> e : pinned.entrySet()) {
            String liveVal = live.get(e.getKey());
            if (!GuardCrypto.constantTimeEquals(e.getValue(), liveVal)) {
                return false;
            }
        }
        return true;
    }

    private static String circuitKey(String principalId, String toolName) {
        return principalId + "::" + toolName;
    }

    private static Double tryDouble(Object val) {
        if (val == null || val instanceof Boolean) {
            return null;
        }
        if (val instanceof Number n) {
            double d = n.doubleValue();
            return Double.isFinite(d) ? d : null;
        }
        try {
            double d = Double.parseDouble(String.valueOf(val));
            return Double.isFinite(d) ? d : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static double asDouble(Object val) {
        Double d = tryDouble(val);
        return d == null ? 0.0 : d;
    }
}
