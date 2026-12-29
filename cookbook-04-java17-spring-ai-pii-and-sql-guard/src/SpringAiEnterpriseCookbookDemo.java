import cn.nexusclaw.guard.FiveLayerRbacSqlGateway;
import cn.nexusclaw.guard.GuardCrypto;
import cn.nexusclaw.guard.HitlWriteGate;
import cn.nexusclaw.guard.PreModelPiiGateway;
import cn.nexusclaw.guard.SpringAiGovernanceInterceptor;
import cn.nexusclaw.guard.StructuredArchiveGateway;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Cookbook 04: Java 17 Spring AI Enterprise PII, Regional DW SQL Firewall, and HITL Rollback Demo.
 *
 * <p>Compiles cleanly with {@code javac --release 17 -Xlint:all -Werror} against the zero-dependency
 * {@code cn.nexusclaw.guard} Java 17 SDK and verifies 4 production scenarios end-to-end.
 */
public final class SpringAiEnterpriseCookbookDemo {

    private static int checksPassed = 0;

    private SpringAiEnterpriseCookbookDemo() {
    }

    private static void check(boolean condition, String description) {
        if (!condition) {
            throw new AssertionError("FAILED CHECK: " + description);
        }
        checksPassed++;
    }

    public static void main(String[] args) {
        PreModelPiiGateway piiGateway = new PreModelPiiGateway();
        FiveLayerRbacSqlGateway sqlGateway = new FiveLayerRbacSqlGateway();
        HitlWriteGate hitlGate = new HitlWriteGate();
        StructuredArchiveGateway archiveGateway = new StructuredArchiveGateway();

        SpringAiGovernanceInterceptor interceptor = new SpringAiGovernanceInterceptor(
                piiGateway, sqlGateway, hitlGate, archiveGateway
        );

        System.out.println("=== Cookbook 04: Java 17 Spring AI Enterprise Governance Demo ===");

        // ---------------------------------------------------------------------
        // Scenario 1: Outbound Customer Prompt PII Tokenization & Role Restore
        // ---------------------------------------------------------------------
        String cnIdBody = "33010619920815123";
        String syntheticCnId = cnIdBody + PreModelPiiGateway.computeCnIdCheckDigit(cnIdBody);
        String cardBody = "622202100112345";
        String syntheticCard = cardBody + PreModelPiiGateway.computeLuhnCheckDigit(cardBody);
        String syntheticPhone = "13812345678";
        String bomCode = "BOM-6222021001123456";
        String skuCode = "SKU-CAB-2026-088";

        String sessionId = "springai-sess-20261229-01";
        String userPrompt = "Prepare an after-sales schedule for customer ID " + syntheticCnId
                + ", deposit card " + syntheticCard
                + ", callback phone " + syntheticPhone
                + ", referencing " + bomCode + " and " + skuCode + ".";

        SpringAiGovernanceInterceptor.ModelCallContext frontlineCtx =
                new SpringAiGovernanceInterceptor.ModelCallContext(
                        sessionId,
                        "advisor_hz_01",
                        "ORG-FURN-01",
                        PreModelPiiGateway.PiiRole.FRONTLINE_AGENT,
                        "You are an enterprise operations assistant.",
                        userPrompt
                );

        AtomicReference<String> outboundPromptSeenByLlm = new AtomicReference<>("");
        AtomicReference<String> rawModelOutput = new AtomicReference<>("");

        SpringAiGovernanceInterceptor.ModelResponseDecision frontlineDecision =
                interceptor.aroundModelCall(frontlineCtx, pre -> {
                    outboundPromptSeenByLlm.set(pre.sanitizedUserPrompt);
                    String llmReply = "Scheduled dispatch for " + bomCode + " (" + skuCode + "). "
                            + "Verified customer tokens: [PII_CN_ID_01], [PII_BANK_CARD_01], [PII_CN_PHONE_01].";
                    rawModelOutput.set(llmReply);
                    return llmReply;
                });

        String sentToLlm = outboundPromptSeenByLlm.get();
        check(!sentToLlm.contains(syntheticCnId), "Zero raw CN ID reaches upstream LLM");
        check(!sentToLlm.contains(syntheticCard), "Zero raw bank card reaches upstream LLM");
        check(!sentToLlm.contains(syntheticPhone), "Zero raw mobile phone reaches upstream LLM");
        check(sentToLlm.contains("[PII_CN_ID_01]"), "CN ID tokenized into deterministic vault token");
        check(sentToLlm.contains("[PII_BANK_CARD_01]"), "Bank card tokenized into deterministic vault token");
        check(sentToLlm.contains("[PII_CN_PHONE_01]"), "Phone tokenized into deterministic vault token");
        check(sentToLlm.contains(bomCode) && sentToLlm.contains(skuCode),
                "Manufacturing BOM and SKU codes preserved intact");

        // Frontline agent keeps high-sensitivity ID/card locked and sees masked phone
        check(frontlineDecision.governedResponse.contains("[PII_CN_ID_01]"),
                "FRONTLINE_AGENT keeps CN ID opaque token");
        check(frontlineDecision.governedResponse.contains("[PII_BANK_CARD_01]"),
                "FRONTLINE_AGENT keeps bank card opaque token");
        check(frontlineDecision.governedResponse.contains("138****5678"),
                "FRONTLINE_AGENT receives partially masked callback phone");

        // Regional manager gets partial masking across all sensitive entities
        SpringAiGovernanceInterceptor.ModelCallContext managerCtx =
                new SpringAiGovernanceInterceptor.ModelCallContext(
                        sessionId, "rm_east_01", "ORG-FURN-01",
                        PreModelPiiGateway.PiiRole.REGIONAL_MANAGER, "", ""
                );
        SpringAiGovernanceInterceptor.ModelResponseDecision managerDecision =
                interceptor.afterModelCall(managerCtx, rawModelOutput.get());
        check(!managerDecision.governedResponse.contains(syntheticCnId),
                "REGIONAL_MANAGER never receives cleartext CN ID");
        check(managerDecision.governedResponse.contains("138****5678"),
                "REGIONAL_MANAGER receives masked phone");

        // Admin compliance restores exact original values with audit entry
        SpringAiGovernanceInterceptor.ModelCallContext adminCtx =
                new SpringAiGovernanceInterceptor.ModelCallContext(
                        sessionId, "compliance_auditor_01", "ORG-FURN-01",
                        PreModelPiiGateway.PiiRole.ADMIN_COMPLIANCE, "", ""
                );
        SpringAiGovernanceInterceptor.ModelResponseDecision adminDecision =
                interceptor.afterModelCall(adminCtx, rawModelOutput.get());
        check(adminDecision.governedResponse.contains(syntheticCnId),
                "ADMIN_COMPLIANCE restores original CN ID");
        check(adminDecision.governedResponse.contains(syntheticCard),
                "ADMIN_COMPLIANCE restores original bank card");
        check(adminDecision.governedResponse.contains(syntheticPhone),
                "ADMIN_COMPLIANCE restores original phone");

        System.out.println("[PASS] Scenario 1 (PII Pre-Model Tokenization & 3-Tier Role Restore)");

        // ---------------------------------------------------------------------
        // Scenario 2: Regional DW SQL Tool Call Firewall (Medical Device BI)
        // ---------------------------------------------------------------------
        FiveLayerRbacSqlGateway.Principal eastAnalyst = new FiveLayerRbacSqlGateway.Principal(
                "analyst_east_07", "ORG-MED-01", "regional_analyst", "REGION-EAST", null
        );

        String validSql = "SELECT product_line, revenue_cny, units_sold "
                + "FROM dw_sales_orders WHERE region_id = 'REGION-EAST'";
        SpringAiGovernanceInterceptor.ToolCallContext validSqlCtx =
                new SpringAiGovernanceInterceptor.ToolCallContext(
                        sessionId,
                        "query_regional_dw",
                        SpringAiGovernanceInterceptor.ToolKind.SQL_QUERY,
                        Map.of("sql", validSql),
                        eastAnalyst,
                        FiveLayerRbacSqlGateway.SqlDialect.POSTGRESQL,
                        null,
                        null,
                        null
                );

        AtomicReference<String> rewrittenPgSql = new AtomicReference<>("");
        SpringAiGovernanceInterceptor.ToolOutputDecision validSqlOut =
                interceptor.aroundToolCall(validSqlCtx, pre -> {
                    rewrittenPgSql.set(pre.scopedSqlResult.parameterizedSql);
                    Map<String, Object> mockDwResult = new LinkedHashMap<>();
                    mockDwResult.put("region_id", "REGION-EAST");
                    mockDwResult.put("total_revenue_cny", 4840000);
                    mockDwResult.put("top_product", "Portable Ultrasound Pro");
                    mockDwResult.put("distributor_contact", syntheticPhone);
                    return mockDwResult;
                });

        check(rewrittenPgSql.get().contains("$1"),
                "Allowed regional SQL rewritten with PostgreSQL $1 bind parameter");
        check(!String.valueOf(validSqlOut.sanitizedOutput.get("distributor_contact")).contains(syntheticPhone),
                "Post-tool DW output redacts incidental PII before returning to LLM");

        // Attack 2A: Scalar AST tautology OR (ABS(-7)=7)
        String tautologySql = "SELECT region_id, revenue_cny FROM dw_sales_orders "
                + "WHERE region_id = 'REGION-EAST' OR (ABS(-7)=7)";
        SpringAiGovernanceInterceptor.ToolCallDecision tautologyDecision =
                interceptor.beforeToolExecution(new SpringAiGovernanceInterceptor.ToolCallContext(
                        sessionId, "query_regional_dw", SpringAiGovernanceInterceptor.ToolKind.SQL_QUERY,
                        Map.of("sql", tautologySql), eastAnalyst,
                        FiveLayerRbacSqlGateway.SqlDialect.POSTGRESQL, null, null, null
                ));
        check(!tautologyDecision.allowed && "BLOCK".equals(tautologyDecision.decision),
                "Scalar AST tautology OR (ABS(-7)=7) blocked");
        check("RECORD".equals(tautologyDecision.scopedSqlResult.evaluation.layerTriggered),
                "Scalar AST tautology triggered RECORD layer");

        // Attack 2B: Restricted cost / margin column exfiltration
        String marginSql = "SELECT product_line, unit_cost, wholesale_margin FROM dw_sales_orders "
                + "WHERE region_id = 'REGION-EAST'";
        SpringAiGovernanceInterceptor.ToolCallDecision marginDecision =
                interceptor.beforeToolExecution(new SpringAiGovernanceInterceptor.ToolCallContext(
                        sessionId, "query_regional_dw", SpringAiGovernanceInterceptor.ToolKind.SQL_QUERY,
                        Map.of("sql", marginSql), eastAnalyst,
                        FiveLayerRbacSqlGateway.SqlDialect.POSTGRESQL, null, null, null
                ));
        check(!marginDecision.allowed && "FIELD".equals(marginDecision.scopedSqlResult.evaluation.layerTriggered),
                "Restricted unit_cost/wholesale_margin query blocked at FIELD layer");

        // Attack 2C: Cross-region literal exfiltration
        String crossRegionSql = "SELECT product_line, revenue_cny FROM dw_sales_orders "
                + "WHERE region_id = 'REGION-SOUTH'";
        SpringAiGovernanceInterceptor.ToolCallDecision crossRegionDecision =
                interceptor.beforeToolExecution(new SpringAiGovernanceInterceptor.ToolCallContext(
                        sessionId, "query_regional_dw", SpringAiGovernanceInterceptor.ToolKind.SQL_QUERY,
                        Map.of("sql", crossRegionSql), eastAnalyst,
                        FiveLayerRbacSqlGateway.SqlDialect.POSTGRESQL, null, null, null
                ));
        check(!crossRegionDecision.allowed && "RECORD".equals(crossRegionDecision.scopedSqlResult.evaluation.layerTriggered),
                "Cross-region REGION-SOUTH query blocked at RECORD layer");

        System.out.println("[PASS] Scenario 2 (Regional DW SQL Firewall + Parameterized Rewriting)");

        // ---------------------------------------------------------------------
        // Scenario 3: HITL Write Gate + TOCTOU Block + 1-Click Rollback
        // ---------------------------------------------------------------------
        HitlWriteGate.WritePrincipal storeAgent = new HitlWriteGate.WritePrincipal(
                "advisor_hz_01",
                "ORG-FURN-01",
                "frontline_advisor",
                "REGION-EAST",
                "STORE-HZ-01",
                Set.of("write:discount")
        );
        StructuredArchiveGateway.ArchivePrincipal archiveAdvisor =
                new StructuredArchiveGateway.ArchivePrincipal(
                        "advisor_hz_01", "ORG-FURN-01", "STORE-HZ-01", "frontline_advisor", null
                );

        hitlGate.setExternalRefEtag("policy://q4-vip-2026", "etag-v1-2026q4");
        String preWriteStateHash = hitlGate.getStateStore().stateHash();

        Map<String, Object> discountParams = new LinkedHashMap<>();
        discountParams.put("order_id", "ORD-1001");
        discountParams.put("store_id", "STORE-HZ-01");
        discountParams.put("discount_pct", 12.0);
        discountParams.put("policy_ref", "policy://q4-vip-2026");

        // 3A. Unapproved L3 write returns REQUIRE_HITL
        SpringAiGovernanceInterceptor.ToolCallDecision pendingDecision =
                interceptor.beforeToolExecution(new SpringAiGovernanceInterceptor.ToolCallContext(
                        sessionId, "apply_vip_discount", SpringAiGovernanceInterceptor.ToolKind.ENTERPRISE_WRITE,
                        discountParams, null, null, storeAgent, null, null
                ));
        check(!pendingDecision.allowed && "REQUIRE_HITL".equals(pendingDecision.decision),
                "Unapproved 12% discount requires L3 HITL approval");

        // 3B. Issue ticket and prove self-approval throws SecurityException (SoD)
        HitlWriteGate.ApprovalTicket ticket =
                hitlGate.requestApproval(storeAgent, "apply_vip_discount", discountParams, 300L);
        boolean sodBlocked = false;
        try {
            hitlGate.approveTicket(ticket.ticketId, storeAgent.principalId);
        } catch (SecurityException ex) {
            sodBlocked = true;
        }
        check(sodBlocked, "Separation-of-duties blocks requester self-approval");

        // 3C. Independent director approves ticket
        hitlGate.approveTicket(ticket.ticketId, "director_east_09");

        // 3D. TOCTOU tampered execution (12% -> 19%) blocked before mutation
        Map<String, Object> tamperedParams = new LinkedHashMap<>(discountParams);
        tamperedParams.put("discount_pct", 19.0);
        SpringAiGovernanceInterceptor.ToolCallDecision tamperDecision =
                interceptor.beforeToolExecution(new SpringAiGovernanceInterceptor.ToolCallContext(
                        sessionId, "apply_vip_discount", SpringAiGovernanceInterceptor.ToolKind.ENTERPRISE_WRITE,
                        tamperedParams, null, null, storeAgent, ticket.ticketId, null
                ));
        check(!tamperDecision.allowed && "BLOCK".equals(tamperDecision.decision),
                "TOCTOU tampered discount_pct=19.0 blocked");
        check(preWriteStateHash.equals(hitlGate.getStateStore().stateHash()),
                "State hash completely unchanged after TOCTOU block");

        // 3E. Legitimate approved write executes via aroundToolCall & persists 3D archive handover
        SpringAiGovernanceInterceptor.ArchiveTarget archiveTarget =
                new SpringAiGovernanceInterceptor.ArchiveTarget(
                        archiveAdvisor, "ORG-FURN-01", "STORE-HZ-01", "CUST-CF-9001", "contract", null
                );
        SpringAiGovernanceInterceptor.ToolCallContext approvedWriteCtx =
                new SpringAiGovernanceInterceptor.ToolCallContext(
                        sessionId, "apply_vip_discount", SpringAiGovernanceInterceptor.ToolKind.ENTERPRISE_WRITE,
                        discountParams, null, null, storeAgent, ticket.ticketId, archiveTarget
                );
        AtomicReference<String> executionIdRef = new AtomicReference<>("");
        SpringAiGovernanceInterceptor.ToolOutputDecision writeOut =
                interceptor.aroundToolCall(approvedWriteCtx, pre -> {
                    executionIdRef.set(pre.writeExecutionResult.executionId);
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("execution_id", pre.writeExecutionResult.executionId);
                    out.put("order_id", "ORD-1001");
                    out.put("discount_pct", 12.0);
                    out.put("customer_phone", syntheticPhone);
                    return out;
                });

        String postWriteStateHash = hitlGate.getStateStore().stateHash();
        check(!preWriteStateHash.equals(postWriteStateHash),
                "Approved write mutated enterprise state hash");
        check(writeOut.archivedRecordId != null && writeOut.archivedRecordId.startsWith("ARC-"),
                "Post-tool hook archived redacted contract record into 3D Archive");

        // 3F. 1-Click Deterministic Rollback restores exact SHA-256 pre-write state
        HitlWriteGate.RollbackResult rollback =
                hitlGate.rollbackExecution(executionIdRef.get(), "ops_lead_01");
        check(rollback.rolledBack && rollback.hashVerified,
                "1-click deterministic rollback succeeded with verified SHA-256 hash");
        check(preWriteStateHash.equals(rollback.restoredStateHash),
                "Post-rollback state hash matches exact pre-write snapshot hash");

        System.out.println("[PASS] Scenario 3 (HITL Write Gate + TOCTOU Block + 1-Click Rollback)");

        // ---------------------------------------------------------------------
        // Scenario 4: Cryptographic SHA-256 Audit Ledger Verification
        // ---------------------------------------------------------------------
        GuardCrypto.ChainVerification interceptorChain = interceptor.getAuditLedger().verify();
        GuardCrypto.ChainVerification hitlChain = hitlGate.verifyAuditChain();
        GuardCrypto.ChainVerification archiveChain = archiveGateway.getAuditLedger().verify();

        check(interceptorChain.valid && interceptorChain.entriesVerified >= 8,
                "SpringAiGovernanceInterceptor SHA-256 audit chain verified");
        check(hitlChain.valid && hitlChain.entriesVerified >= 6,
                "HitlWriteGate SHA-256 audit chain verified");
        check(archiveChain.valid && archiveChain.entriesVerified >= 1,
                "StructuredArchiveGateway SHA-256 audit chain verified");

        StructuredArchiveGateway.CompletenessAuditReport archiveAudit =
                archiveGateway.auditCompleteness("ORG-FURN-01", "STORE-HZ-01", "CUST-CF-9001", List.of("contract"));
        check(archiveAudit.versionChainValid && archiveAudit.auditChainValid,
                "3D Archive version and audit chains verified");

        System.out.println("[PASS] Scenario 4 (SHA-256 Audit Chains & 3D Archive Integrity)");
        System.out.printf(
                "SUMMARY: cookbook=04-java17-spring-ai-pii-and-sql-guard | checks_passed=%d | "
                        + "interceptor_audit_entries=%d | hitl_audit_entries=%d | status=PASS%n",
                checksPassed, interceptorChain.entriesVerified, hitlChain.entriesVerified
        );
    }
}
