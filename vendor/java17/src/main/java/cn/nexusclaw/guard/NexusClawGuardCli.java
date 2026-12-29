package cn.nexusclaw.guard;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Executable CLI self-check and demo runner for {@code cn.nexusclaw:nexusclaw-guard}.
 *
 * <p>Usage:
 * <pre>
 *   java -cp build/classes cn.nexusclaw.guard.NexusClawGuardCli --self-check
 *   java -cp build/classes cn.nexusclaw.guard.NexusClawGuardCli --demo
 * </pre>
 */
public final class NexusClawGuardCli {

    private NexusClawGuardCli() {
    }

    public static void main(String[] args) {
        String mode = (args != null && args.length > 0) ? args[0] : "--self-check";
        if ("--demo".equalsIgnoreCase(mode)) {
            runDemo();
            return;
        }
        if ("--self-check".equalsIgnoreCase(mode)) {
            int exitCode = runSelfCheck();
            if (exitCode != 0) {
                System.exit(exitCode);
            }
            return;
        }
        System.err.println("Usage: NexusClawGuardCli [--self-check | --demo]");
        System.exit(2);
    }

    public static int runSelfCheck() {
        int checksPassed = 0;
        try {
            // 1. Pre-Model PII Gateway
            PreModelPiiGateway pii = new PreModelPiiGateway();
            String validCnId = "11010519900307" + "123" + PreModelPiiGateway.computeCnIdCheckDigit("11010519900307123");
            String validCard = "622202123456789" + PreModelPiiGateway.computeLuhnCheckDigit("622202123456789");
            String input = "Customer ID " + validCnId + ", card " + validCard
                    + ", BOM-6222021234567890 SKU-13812345678";
            PreModelPiiGateway.RedactionResult rr = pii.redactText("cli-sess-1", input);
            require(rr.entities.size() == 2, "PII should redact 2 entities and suppress BOM/SKU");
            require(!rr.redactedText.contains(validCnId), "CN ID must not leak");
            require(rr.redactedText.contains("BOM-6222021234567890"), "BOM code must survive");
            String restoredAdmin = pii.restoreText("cli-sess-1", rr.redactedText, PreModelPiiGateway.PiiRole.ADMIN_COMPLIANCE);
            require(restoredAdmin.contains(validCnId), "ADMIN_COMPLIANCE restore failed");
            checksPassed++;

            // 2. 5-Layer RBAC SQL Firewall
            FiveLayerRbacSqlGateway sql = new FiveLayerRbacSqlGateway();
            FiveLayerRbacSqlGateway.Principal analyst = new FiveLayerRbacSqlGateway.Principal(
                    "u-100", "ORG-MED-01", "regional_analyst", "EAST", null
            );
            FiveLayerRbacSqlGateway.SqlEvaluationResult ok = sql.evaluate(
                    analyst, "SELECT order_id, COUNT(*) FROM dw_sales_orders WHERE region_id = 'EAST' GROUP BY order_id"
            );
            require(ok.allowed, "Valid scoped SQL should be allowed");
            FiveLayerRbacSqlGateway.SqlEvaluationResult taut = sql.evaluate(
                    analyst, "SELECT order_id FROM dw_sales_orders WHERE region_id = 'EAST' OR ABS(-7) = 7"
            );
            require(!taut.allowed && "RECORD".equals(taut.layerTriggered), "ABS(-7)=7 tautology must be blocked");
            FiveLayerRbacSqlGateway.ScopedQueryResult pg = sql.rewriteParameterized(
                    analyst, "SELECT order_id FROM dw_sales_orders WHERE region_id = 'EAST'",
                    FiveLayerRbacSqlGateway.SqlDialect.POSTGRESQL
            );
            require(pg.allowed && pg.parameterizedSql.contains("$1"), "PostgreSQL scoped bind rewrite failed");
            checksPassed++;

            // 3. HITL Write Gate (TOCTOU + ETag + Rollback + Audit Chain)
            HitlWriteGate hitl = new HitlWriteGate();
            hitl.setExternalRefEtag("policy://discount/v1", "etag-v1");
            HitlWriteGate.WritePrincipal mgr = new HitlWriteGate.WritePrincipal(
                    "u-mgr", "ORG-FURN-01", "store_manager", "EAST", "STORE-HZ-01",
                    Set.of("write:discount")
            );
            Map<String, Object> params = Map.of(
                    "order_id", "ORD-1001",
                    "store_id", "STORE-HZ-01",
                    "discount_pct", 12,
                    "policy_ref", "policy://discount/v1"
            );
            HitlWriteGate.ApprovalTicket ticket = hitl.requestApproval(mgr, "apply_vip_discount", params, 300);
            hitl.approveTicket(ticket.ticketId, "u-director");
            HitlWriteGate.WriteExecutionResult exec = hitl.executeWrite(mgr, "apply_vip_discount", params, ticket.ticketId);
            require(exec.executed, "Approved HITL write should execute");
            HitlWriteGate.RollbackResult rb = hitl.rollbackExecution(exec.executionId, "u-ops");
            require(rb.rolledBack && rb.hashVerified, "1-click deterministic rollback hash verification failed");
            require(hitl.verifyAuditChain().valid, "HITL audit chain verification failed");
            checksPassed++;

            // 4. 3D Structured Archive Gateway
            StructuredArchiveGateway archive = new StructuredArchiveGateway();
            StructuredArchiveGateway.ArchivePrincipal advisor = new StructuredArchiveGateway.ArchivePrincipal(
                    "u-adv", "ORG-FURN-01", "STORE-HZ-01", "frontline_advisor", null
            );
            archive.appendRecord(advisor, "ORG-FURN-01", "STORE-HZ-01", "CUST-001", "lead_intake",
                    Map.of("contact_note", "Call 13812345678", "wholesale_margin", 0.32), null);
            StructuredArchiveGateway.HandoverDossier dossier = archive.buildHandoverDossier(
                    advisor, "ORG-FURN-01", "STORE-HZ-01", "CUST-001", pii
            );
            require(dossier.allowed && dossier.redactedEntitiesCount == 1 && !dossier.dossierSha256.isEmpty(),
                    "Handover dossier export failed");
            checksPassed++;

            // 5. Spring AI Governance Interceptor
            SpringAiGovernanceInterceptor interceptor = new SpringAiGovernanceInterceptor(pii, sql, hitl, archive);
            SpringAiGovernanceInterceptor.ModelCallContext mctx = new SpringAiGovernanceInterceptor.ModelCallContext(
                    "cli-spring-1", "u-adv", "ORG-FURN-01", PreModelPiiGateway.PiiRole.REGIONAL_MANAGER,
                    "Enterprise assistant", "Verify phone 13911112222"
            );
            SpringAiGovernanceInterceptor.ModelResponseDecision mres = interceptor.aroundModelCall(
                    mctx, pre -> "Echo token: " + pre.sanitizedUserPrompt
            );
            require(mres.governedResponse.contains("139****2222"), "Spring AI aroundModelCall masking failed");
            require(interceptor.getAuditLedger().verify().valid, "Interceptor audit chain invalid");
            checksPassed++;

            System.out.println("[NexusClawGuardCli] SELF-CHECK PASSED (" + checksPassed + "/5 subsystems verified, JDK 17 zero-dep)");
            return 0;
        } catch (Throwable t) {
            System.err.println("[NexusClawGuardCli] SELF-CHECK FAILED: " + t.getMessage());
            t.printStackTrace(System.err);
            return 1;
        }
    }

    private static void runDemo() {
        System.out.println("=== NexusClaw Guard SDK for Java 17 (Zero-Dependency Demo) ===");
        PreModelPiiGateway pii = new PreModelPiiGateway();
        String demoIban = PreModelPiiGateway.buildValidIban("DE", "370400440532013000");
        PreModelPiiGateway.RedactionResult res = pii.redactText(
                "demo-01",
                "Wire settlement to IBAN " + demoIban + " for shipment PALLET-6222021234567890"
        );
        System.out.println("Redacted prompt : " + res.redactedText);
        System.out.println("Manager restore : " + pii.restoreText("demo-01", res.redactedText, PreModelPiiGateway.PiiRole.REGIONAL_MANAGER));
        System.out.println("Frontline view  : " + pii.restoreText("demo-01", res.redactedText, PreModelPiiGateway.PiiRole.FRONTLINE_AGENT));
        int status = runSelfCheck();
        if (status != 0) {
            System.exit(status);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
