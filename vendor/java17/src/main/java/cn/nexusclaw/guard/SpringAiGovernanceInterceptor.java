package cn.nexusclaw.guard;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Zero-dependency Spring AI / Spring AI Alibaba / Spring Boot compatible functional
 * governance interceptor contract.
 *
 * <p>Mirrors Spring AI's {@code CallAroundAdvisor} and tool-call advisor lifecycles
 * ({@code beforeModelCall}, {@code afterModelCall}, {@code beforeToolExecution},
 * {@code afterToolExecution}) without requiring Spring JARs on the compile classpath.
 * See {@code SpringBootAutoConfigExample.java.txt} for copy-paste {@code @Bean} wiring
 * with Spring Boot 3.x and Spring AI {@code ChatClient}.
 */
public final class SpringAiGovernanceInterceptor {

    public enum ToolKind {
        SQL_QUERY,
        ENTERPRISE_WRITE,
        READ_ONLY
    }

    /**
     * Context passed to {@link #beforeModelCall} and {@link #afterModelCall}.
     */
    public static final class ModelCallContext {
        public final String sessionId;
        public final String principalId;
        public final String orgId;
        public final PreModelPiiGateway.PiiRole piiRole;
        public final String systemPrompt;
        public final String userPrompt;

        public ModelCallContext(
                String sessionId,
                String principalId,
                String orgId,
                PreModelPiiGateway.PiiRole piiRole,
                String systemPrompt,
                String userPrompt
        ) {
            this.sessionId = sessionId;
            this.principalId = principalId;
            this.orgId = orgId;
            this.piiRole = piiRole;
            this.systemPrompt = systemPrompt == null ? "" : systemPrompt;
            this.userPrompt = userPrompt == null ? "" : userPrompt;
        }
    }

    /**
     * Pre-model decision carrying PII-sanitized prompts ready to send to the LLM.
     */
    public static final class ModelCallDecision {
        public final boolean allowed;
        public final String sanitizedSystemPrompt;
        public final String sanitizedUserPrompt;
        public final int redactedEntitiesCount;
        public final List<PreModelPiiGateway.RedactedEntity> entities;
        public final String auditHash;

        public ModelCallDecision(
                boolean allowed,
                String sanitizedSystemPrompt,
                String sanitizedUserPrompt,
                List<PreModelPiiGateway.RedactedEntity> entities,
                String auditHash
        ) {
            this.allowed = allowed;
            this.sanitizedSystemPrompt = sanitizedSystemPrompt;
            this.sanitizedUserPrompt = sanitizedUserPrompt;
            this.entities = List.copyOf(entities);
            this.redactedEntitiesCount = this.entities.size();
            this.auditHash = auditHash;
        }
    }

    /**
     * Post-model decision carrying role-scoped restored/masked response text.
     */
    public static final class ModelResponseDecision {
        public final String governedResponse;
        public final PreModelPiiGateway.PiiRole appliedRole;
        public final String auditHash;

        public ModelResponseDecision(
                String governedResponse,
                PreModelPiiGateway.PiiRole appliedRole,
                String auditHash
        ) {
            this.governedResponse = governedResponse;
            this.appliedRole = appliedRole;
            this.auditHash = auditHash;
        }
    }

    /**
     * Optional 3D archive target attached to a tool call for automatic handover persistence.
     */
    public static final class ArchiveTarget {
        public final StructuredArchiveGateway.ArchivePrincipal archivePrincipal;
        public final String orgId;
        public final String storeOrRegionId;
        public final String customerId;
        public final String stage;
        public final String parentRecordId;

        public ArchiveTarget(
                StructuredArchiveGateway.ArchivePrincipal archivePrincipal,
                String orgId,
                String storeOrRegionId,
                String customerId,
                String stage,
                String parentRecordId
        ) {
            this.archivePrincipal = archivePrincipal;
            this.orgId = orgId;
            this.storeOrRegionId = storeOrRegionId;
            this.customerId = customerId;
            this.stage = stage;
            this.parentRecordId = parentRecordId;
        }
    }

    /**
     * Context passed to {@link #beforeToolExecution} and {@link #afterToolExecution}.
     */
    public static final class ToolCallContext {
        public final String sessionId;
        public final String toolName;
        public final ToolKind toolKind;
        public final Map<String, Object> arguments;
        public final FiveLayerRbacSqlGateway.Principal sqlPrincipal;
        public final FiveLayerRbacSqlGateway.SqlDialect sqlDialect;
        public final HitlWriteGate.WritePrincipal writePrincipal;
        public final String approvalTicketId;
        public final ArchiveTarget archiveTarget;

        public ToolCallContext(
                String sessionId,
                String toolName,
                ToolKind toolKind,
                Map<String, Object> arguments,
                FiveLayerRbacSqlGateway.Principal sqlPrincipal,
                FiveLayerRbacSqlGateway.SqlDialect sqlDialect,
                HitlWriteGate.WritePrincipal writePrincipal,
                String approvalTicketId,
                ArchiveTarget archiveTarget
        ) {
            this.sessionId = sessionId;
            this.toolName = toolName;
            this.toolKind = toolKind;
            this.arguments = arguments == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(arguments));
            this.sqlPrincipal = sqlPrincipal;
            this.sqlDialect = sqlDialect == null ? FiveLayerRbacSqlGateway.SqlDialect.POSTGRESQL : sqlDialect;
            this.writePrincipal = writePrincipal;
            this.approvalTicketId = approvalTicketId;
            this.archiveTarget = archiveTarget;
        }
    }

    /**
     * Pre-tool governance verdict.
     */
    public static final class ToolCallDecision {
        public final boolean allowed;
        public final String decision; // ALLOW, BLOCK, REQUIRE_HITL
        public final String reason;
        public final Map<String, Object> sanitizedArguments;
        public final FiveLayerRbacSqlGateway.ScopedQueryResult scopedSqlResult;
        public final HitlWriteGate.WriteExecutionResult writeExecutionResult;
        public final String auditHash;

        public ToolCallDecision(
                boolean allowed,
                String decision,
                String reason,
                Map<String, Object> sanitizedArguments,
                FiveLayerRbacSqlGateway.ScopedQueryResult scopedSqlResult,
                HitlWriteGate.WriteExecutionResult writeExecutionResult,
                String auditHash
        ) {
            this.allowed = allowed;
            this.decision = decision;
            this.reason = reason;
            this.sanitizedArguments = sanitizedArguments == null
                    ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(sanitizedArguments));
            this.scopedSqlResult = scopedSqlResult;
            this.writeExecutionResult = writeExecutionResult;
            this.auditHash = auditHash;
        }
    }

    /**
     * Post-tool governance verdict with PII-redacted tool output and optional archive record ID.
     */
    public static final class ToolOutputDecision {
        public final Map<String, Object> sanitizedOutput;
        public final int redactedEntitiesCount;
        public final String archivedRecordId;
        public final String auditHash;

        public ToolOutputDecision(
                Map<String, Object> sanitizedOutput,
                int redactedEntitiesCount,
                String archivedRecordId,
                String auditHash
        ) {
            this.sanitizedOutput = Collections.unmodifiableMap(new LinkedHashMap<>(sanitizedOutput));
            this.redactedEntitiesCount = redactedEntitiesCount;
            this.archivedRecordId = archivedRecordId;
            this.auditHash = auditHash;
        }
    }

    private final PreModelPiiGateway piiGateway;
    private final FiveLayerRbacSqlGateway sqlGateway;
    private final HitlWriteGate hitlWriteGate;
    private final StructuredArchiveGateway archiveGateway;
    private final GuardCrypto.HashChainLedger ledger = new GuardCrypto.HashChainLedger();

    public SpringAiGovernanceInterceptor(
            PreModelPiiGateway piiGateway,
            FiveLayerRbacSqlGateway sqlGateway,
            HitlWriteGate hitlWriteGate,
            StructuredArchiveGateway archiveGateway
    ) {
        this.piiGateway = piiGateway;
        this.sqlGateway = sqlGateway;
        this.hitlWriteGate = hitlWriteGate;
        this.archiveGateway = archiveGateway;
    }

    public GuardCrypto.HashChainLedger getAuditLedger() {
        return ledger;
    }

    /**
     * Pre-model advisor hook: redacts PII in system &amp; user prompts before LLM invocation.
     */
    public ModelCallDecision beforeModelCall(ModelCallContext ctx) {
        PreModelPiiGateway.RedactionResult sysRes = piiGateway.redactText(ctx.sessionId, ctx.systemPrompt);
        PreModelPiiGateway.RedactionResult usrRes = piiGateway.redactText(ctx.sessionId, ctx.userPrompt);
        java.util.ArrayList<PreModelPiiGateway.RedactedEntity> combined = new java.util.ArrayList<>();
        combined.addAll(sysRes.entities);
        combined.addAll(usrRes.entities);

        GuardCrypto.AuditEntry entry = ledger.append("MODEL_CALL_PRE_GUARD", Map.of(
                "session_id", ctx.sessionId,
                "principal_id", String.valueOf(ctx.principalId),
                "org_id", String.valueOf(ctx.orgId),
                "redacted_entities", combined.size()
        ));
        return new ModelCallDecision(
                true, sysRes.redactedText, usrRes.redactedText, combined, entry.entryHash
        );
    }

    /**
     * Post-model advisor hook: applies role-scoped PII restoration/masking to LLM output.
     */
    public ModelResponseDecision afterModelCall(ModelCallContext ctx, String rawModelResponse) {
        String governed = piiGateway.restoreText(ctx.sessionId, rawModelResponse, ctx.piiRole);
        GuardCrypto.AuditEntry entry = ledger.append("MODEL_CALL_POST_GUARD", Map.of(
                "session_id", ctx.sessionId,
                "principal_id", String.valueOf(ctx.principalId),
                "applied_role", ctx.piiRole == null ? "NONE" : ctx.piiRole.name(),
                "response_sha256", GuardCrypto.sha256String(governed)
        ));
        return new ModelResponseDecision(governed, ctx.piiRole, entry.entryHash);
    }

    /**
     * Functional {@code CallAroundAdvisor}-style wrapper combining pre-model and post-model hooks.
     */
    public ModelResponseDecision aroundModelCall(
            ModelCallContext ctx,
            Function<ModelCallDecision, String> modelInvoker
    ) {
        ModelCallDecision pre = beforeModelCall(ctx);
        String rawResponse = modelInvoker.apply(pre);
        return afterModelCall(ctx, rawResponse);
    }

    /**
     * Pre-tool execution hook enforcing 5-layer RBAC SQL firewall and HITL write gate.
     */
    public ToolCallDecision beforeToolExecution(ToolCallContext ctx) {
        if (ctx.toolKind == ToolKind.SQL_QUERY) {
            String sql = String.valueOf(ctx.arguments.getOrDefault("sql", ""));
            FiveLayerRbacSqlGateway.ScopedQueryResult scoped =
                    sqlGateway.rewriteParameterized(ctx.sqlPrincipal, sql, ctx.sqlDialect);
            String verdict = scoped.allowed ? "ALLOW" : "BLOCK";
            String reason = scoped.allowed ? "OK" : String.join("; ", scoped.evaluation.reasons);
            GuardCrypto.AuditEntry entry = ledger.append("TOOL_SQL_PRE_GUARD", Map.of(
                    "session_id", ctx.sessionId,
                    "tool", ctx.toolName,
                    "decision", verdict,
                    "layer_triggered", String.valueOf(scoped.evaluation.layerTriggered)
            ));
            return new ToolCallDecision(
                    scoped.allowed, verdict, reason, ctx.arguments, scoped, null, entry.entryHash
            );
        }

        if (ctx.toolKind == ToolKind.ENTERPRISE_WRITE) {
            HitlWriteGate.WriteExecutionResult exec = hitlWriteGate.executeWrite(
                    ctx.writePrincipal, ctx.toolName, ctx.arguments, ctx.approvalTicketId
            );
            String decision = exec.executed
                    ? "ALLOW"
                    : ("PENDING_HITL".equals(exec.decision) ? "REQUIRE_HITL" : "BLOCK");
            GuardCrypto.AuditEntry entry = ledger.append("TOOL_WRITE_PRE_GUARD", Map.of(
                    "session_id", ctx.sessionId,
                    "tool", ctx.toolName,
                    "decision", decision,
                    "hitl_decision", exec.decision,
                    "params_hash", exec.paramsHash
            ));
            return new ToolCallDecision(
                    exec.executed, decision, exec.reason, ctx.arguments, null, exec, entry.entryHash
            );
        }

        // READ_ONLY tool: redact PII in inbound arguments before execution
        PreModelPiiGateway.MapRedactionResult rr = piiGateway.redactMap(ctx.sessionId, ctx.arguments);
        GuardCrypto.AuditEntry entry = ledger.append("TOOL_READ_PRE_GUARD", Map.of(
                "session_id", ctx.sessionId,
                "tool", ctx.toolName,
                "redacted_arg_entities", rr.entities.size()
        ));
        return new ToolCallDecision(
                true, "ALLOW", "OK", rr.redactedPayload, null, null, entry.entryHash
        );
    }

    /**
     * Post-tool execution hook: redacts PII in tool output before returning it to the LLM
     * and optionally persists structured handover artifacts into the 3D archive.
     */
    public ToolOutputDecision afterToolExecution(ToolCallContext ctx, Map<String, Object> rawToolOutput) {
        Map<String, Object> safeInput = rawToolOutput == null ? Map.of() : rawToolOutput;
        PreModelPiiGateway.MapRedactionResult rr = piiGateway.redactMap(ctx.sessionId, safeInput);

        String archivedId = null;
        if (ctx.archiveTarget != null && archiveGateway != null) {
            ArchiveTarget t = ctx.archiveTarget;
            StructuredArchiveGateway.ArchiveRecord rec = archiveGateway.appendRecord(
                    t.archivePrincipal, t.orgId, t.storeOrRegionId, t.customerId,
                    t.stage, rr.redactedPayload, t.parentRecordId
            );
            archivedId = rec.recordId;
        }

        GuardCrypto.AuditEntry entry = ledger.append("TOOL_CALL_POST_GUARD", Map.of(
                "session_id", ctx.sessionId,
                "tool", ctx.toolName,
                "redacted_output_entities", rr.entities.size(),
                "archived_record_id", String.valueOf(archivedId)
        ));
        return new ToolOutputDecision(rr.redactedPayload, rr.entities.size(), archivedId, entry.entryHash);
    }

    /**
     * Functional around-tool wrapper: evaluates pre-tool gate, invokes tool if allowed,
     * and governs tool output before returning it to the model loop.
     */
    public ToolOutputDecision aroundToolCall(
            ToolCallContext ctx,
            Function<ToolCallDecision, Map<String, Object>> toolInvoker
    ) {
        ToolCallDecision pre = beforeToolExecution(ctx);
        if (!pre.allowed) {
            Map<String, Object> denied = new LinkedHashMap<>();
            denied.put("blocked", true);
            denied.put("decision", pre.decision);
            denied.put("reason", pre.reason);
            return new ToolOutputDecision(denied, 0, null, pre.auditHash);
        }
        Map<String, Object> rawOutput = toolInvoker.apply(pre);
        return afterToolExecution(ctx, rawOutput);
    }
}
