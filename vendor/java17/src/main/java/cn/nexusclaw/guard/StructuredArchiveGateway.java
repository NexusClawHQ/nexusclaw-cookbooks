package cn.nexusclaw.guard;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 3D Structured Business Entity Archiving Gateway indexed by
 * {@code (orgId, storeOrRegionId, customerId, actorRole, stage)}.
 *
 * <p>Provides:
 * <ul>
 *   <li>Append-only immutable version chaining ({@code contentHash}, {@code prevVersionHash}, {@code recordHash})</li>
 *   <li>Default-deny cross-org, cross-store/region, cross-role, and customer-self-only isolation</li>
 *   <li>Multi-hop handover completeness auditing (missing stages, parent lineage, hash-chain integrity)</li>
 *   <li>Role-filtered, restricted-field-stripped, PII-redacted handover dossier builder sealed with SHA-256</li>
 * </ul>
 *
 * <p>Zero external dependencies (pure JDK 17).
 */
public final class StructuredArchiveGateway {

    /**
     * Caller identity for archive reads/writes and handover dossier exports.
     */
    public static final class ArchivePrincipal {
        public final String principalId;
        public final String orgId;
        public final String storeOrRegionId;
        public final String role;
        public final String customerId; // populated only for role="customer"

        public ArchivePrincipal(
                String principalId,
                String orgId,
                String storeOrRegionId,
                String role,
                String customerId
        ) {
            this.principalId = principalId;
            this.orgId = orgId;
            this.storeOrRegionId = storeOrRegionId;
            this.role = role;
            this.customerId = customerId;
        }
    }

    private static final class RoleArchivePermission {
        final Set<String> allowedStages;
        final Set<String> restrictedFields;
        final boolean customerSelfOnly;
        final boolean crossStoreAllowed;

        RoleArchivePermission(
                Set<String> allowedStages,
                Set<String> restrictedFields,
                boolean customerSelfOnly,
                boolean crossStoreAllowed
        ) {
            this.allowedStages = allowedStages;
            this.restrictedFields = restrictedFields;
            this.customerSelfOnly = customerSelfOnly;
            this.crossStoreAllowed = crossStoreAllowed;
        }
    }

    private static final Map<String, RoleArchivePermission> ROLE_PERMISSIONS = buildRolePermissions();

    private static Map<String, RoleArchivePermission> buildRolePermissions() {
        Map<String, RoleArchivePermission> m = new HashMap<>();
        m.put("customer", new RoleArchivePermission(
                Set.of("lead_intake", "measurement", "vr_design", "contract", "installation", "after_sales"),
                Set.of("wholesale_margin", "unit_cost", "vip_rebate_floor", "internal_escalation_notes", "finance_settlement", "distributor_commission"),
                true, false
        ));
        m.put("frontline_advisor", new RoleArchivePermission(
                Set.of("lead_intake", "measurement", "vr_design", "contract", "installation", "after_sales"),
                Set.of("wholesale_margin", "unit_cost", "vip_rebate_floor", "distributor_commission"),
                false, false
        ));
        m.put("designer", new RoleArchivePermission(
                Set.of("lead_intake", "measurement", "vr_design", "production", "installation"),
                Set.of("wholesale_margin", "unit_cost", "vip_rebate_floor", "finance_settlement", "distributor_commission"),
                false, false
        ));
        m.put("after_sales_engineer", new RoleArchivePermission(
                Set.of("measurement", "production", "installation", "after_sales", "calibration", "rma_triage"),
                Set.of("wholesale_margin", "unit_cost", "vip_rebate_floor", "distributor_commission"),
                false, false
        ));
        m.put("regional_sales_rep", new RoleArchivePermission(
                Set.of("lead_intake", "contract", "calibration", "after_sales", "rma_triage"),
                Set.of("unit_cost", "vip_rebate_floor"),
                false, false
        ));
        m.put("regional_manager", new RoleArchivePermission(
                Set.of("lead_intake", "measurement", "vr_design", "contract", "production", "installation", "after_sales", "calibration", "rma_triage"),
                Set.of("vip_rebate_floor"),
                false, false
        ));
        m.put("admin_compliance", new RoleArchivePermission(
                Set.of("*"),
                Set.of(),
                false, true
        ));
        return Map.copyOf(m);
    }

    /**
     * Immutable versioned 3D business entity archive record.
     */
    public static final class ArchiveRecord {
        public final String recordId;
        public final String orgId;
        public final String storeOrRegionId;
        public final String customerId;
        public final String actorRole;
        public final String stage;
        public final int version;
        public final Map<String, Object> payload;
        public final String parentRecordId;
        public final String contentHash;
        public final String prevVersionHash;
        public final String recordHash;
        public final String createdAt;

        ArchiveRecord(
                String recordId,
                String orgId,
                String storeOrRegionId,
                String customerId,
                String actorRole,
                String stage,
                int version,
                Map<String, Object> payload,
                String parentRecordId,
                String contentHash,
                String prevVersionHash,
                String recordHash,
                String createdAt
        ) {
            this.recordId = recordId;
            this.orgId = orgId;
            this.storeOrRegionId = storeOrRegionId;
            this.customerId = customerId;
            this.actorRole = actorRole;
            this.stage = stage;
            this.version = version;
            this.payload = GuardCrypto.deepCopyMap(payload);
            this.parentRecordId = parentRecordId;
            this.contentHash = contentHash;
            this.prevVersionHash = prevVersionHash;
            this.recordHash = recordHash;
            this.createdAt = createdAt;
        }

        public Map<String, Object> toMap(Map<String, Object> overridePayload) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("record_id", recordId);
            out.put("org_id", orgId);
            out.put("store_or_region_id", storeOrRegionId);
            out.put("customer_id", customerId);
            out.put("actor_role", actorRole);
            out.put("stage", stage);
            out.put("version", version);
            out.put("payload", overridePayload == null ? GuardCrypto.deepCopyMap(payload) : overridePayload);
            out.put("parent_record_id", parentRecordId);
            out.put("content_hash", contentHash);
            out.put("prev_version_hash", prevVersionHash);
            out.put("record_hash", recordHash);
            out.put("created_at", createdAt);
            return out;
        }
    }

    /**
     * Access-controlled query verdict.
     */
    public static final class ArchiveQueryResult {
        public final boolean allowed;
        public final String decision; // ALLOW or BLOCK
        public final List<String> reasons;
        public final List<Map<String, Object>> records;

        public ArchiveQueryResult(boolean allowed, List<String> reasons, List<Map<String, Object>> records) {
            this.allowed = allowed;
            this.decision = allowed ? "ALLOW" : "BLOCK";
            this.reasons = List.copyOf(reasons);
            this.records = List.copyOf(records);
        }
    }

    /**
     * Multi-hop handover completeness &amp; version-chain audit report.
     */
    public static final class CompletenessAuditReport {
        public final String orgId;
        public final String storeOrRegionId;
        public final String customerId;
        public final List<String> requiredStages;
        public final List<String> presentStages;
        public final List<String> missingStages;
        public final double completenessRatio;
        public final int totalRecords;
        public final List<String> orphanedRecordIds;
        public final boolean versionChainValid;
        public final boolean auditChainValid;

        public CompletenessAuditReport(
                String orgId,
                String storeOrRegionId,
                String customerId,
                List<String> requiredStages,
                List<String> presentStages,
                List<String> missingStages,
                double completenessRatio,
                int totalRecords,
                List<String> orphanedRecordIds,
                boolean versionChainValid,
                boolean auditChainValid
        ) {
            this.orgId = orgId;
            this.storeOrRegionId = storeOrRegionId;
            this.customerId = customerId;
            this.requiredStages = List.copyOf(requiredStages);
            this.presentStages = List.copyOf(presentStages);
            this.missingStages = List.copyOf(missingStages);
            this.completenessRatio = completenessRatio;
            this.totalRecords = totalRecords;
            this.orphanedRecordIds = List.copyOf(orphanedRecordIds);
            this.versionChainValid = versionChainValid;
            this.auditChainValid = auditChainValid;
        }
    }

    /**
     * Role-filtered, PII-redacted multi-hop handover dossier sealed with SHA-256.
     */
    public static final class HandoverDossier {
        public final boolean allowed;
        public final String decision;
        public final List<String> reasons;
        public final String orgId;
        public final String storeOrRegionId;
        public final String customerId;
        public final String exportedForRole;
        public final List<Map<String, Object>> timeline;
        public final int redactedEntitiesCount;
        public final String piiSessionId;
        public final String dossierSha256;
        public final String exportedAt;

        public HandoverDossier(
                boolean allowed,
                List<String> reasons,
                String orgId,
                String storeOrRegionId,
                String customerId,
                String exportedForRole,
                List<Map<String, Object>> timeline,
                int redactedEntitiesCount,
                String piiSessionId,
                String dossierSha256
        ) {
            this.allowed = allowed;
            this.decision = allowed ? "ALLOW" : "BLOCK";
            this.reasons = List.copyOf(reasons);
            this.orgId = orgId;
            this.storeOrRegionId = storeOrRegionId;
            this.customerId = customerId;
            this.exportedForRole = exportedForRole;
            this.timeline = List.copyOf(timeline);
            this.redactedEntitiesCount = redactedEntitiesCount;
            this.piiSessionId = piiSessionId;
            this.dossierSha256 = dossierSha256;
            this.exportedAt = GuardCrypto.utcNowIso();
        }
    }

    private final List<ArchiveRecord> allRecords = new ArrayList<>();
    private final Map<String, ArchiveRecord> recordById = new HashMap<>();
    private final Map<String, List<ArchiveRecord>> stageChains = new HashMap<>();
    private final GuardCrypto.HashChainLedger auditLedger = new GuardCrypto.HashChainLedger();
    private final AtomicInteger recordSeq = new AtomicInteger(0);

    public GuardCrypto.HashChainLedger getAuditLedger() {
        return auditLedger;
    }

    /**
     * Appends an immutable versioned record along the 5-tuple coordinate
     * {@code (orgId, storeOrRegionId, customerId, actorRole, stage)}.
     */
    public synchronized ArchiveRecord appendRecord(
            ArchivePrincipal principal,
            String orgId,
            String storeOrRegionId,
            String customerId,
            String stage,
            Map<String, Object> payload,
            String parentRecordId
    ) {
        String denial = checkAccess(principal, orgId, storeOrRegionId, customerId, stage);
        if (denial != null) {
            auditLedger.append("ARCHIVE_WRITE_DENIED", Map.of(
                    "principal", principal == null ? "ANONYMOUS" : principal.principalId,
                    "org_id", String.valueOf(orgId),
                    "store_or_region_id", String.valueOf(storeOrRegionId),
                    "customer_id", String.valueOf(customerId),
                    "stage", String.valueOf(stage),
                    "reason", denial
            ));
            throw new SecurityException(denial);
        }

        String stageKey = orgId + "|" + storeOrRegionId + "|" + customerId + "|" + stage.toLowerCase(Locale.ROOT);
        List<ArchiveRecord> chain = stageChains.computeIfAbsent(stageKey, k -> new ArrayList<>());
        int version = chain.size() + 1;
        String prevVersionHash = chain.isEmpty() ? GuardCrypto.GENESIS_HASH : chain.get(chain.size() - 1).recordHash;
        Map<String, Object> payloadCopy = GuardCrypto.deepCopyMap(payload);
        String contentHash = GuardCrypto.sha256Canonical(payloadCopy);
        String recordId = String.format("ARC-%05d", recordSeq.incrementAndGet());
        String createdAt = GuardCrypto.utcNowIso();
        String recordHash = computeRecordHash(
                recordId, orgId, storeOrRegionId, customerId, principal.role,
                stage.toLowerCase(Locale.ROOT), version, parentRecordId, contentHash, prevVersionHash, createdAt
        );

        ArchiveRecord rec = new ArchiveRecord(
                recordId, orgId, storeOrRegionId, customerId, principal.role,
                stage.toLowerCase(Locale.ROOT), version, payloadCopy, parentRecordId,
                contentHash, prevVersionHash, recordHash, createdAt
        );
        chain.add(rec);
        allRecords.add(rec);
        recordById.put(recordId, rec);

        auditLedger.append("ARCHIVE_APPENDED", Map.of(
                "record_id", recordId,
                "org_id", orgId,
                "store_or_region_id", storeOrRegionId,
                "customer_id", customerId,
                "actor_role", principal.role,
                "stage", rec.stage,
                "version", version,
                "record_hash", recordHash
        ));
        return rec;
    }

    /**
     * Queries archived records for a customer entity with strict cross-org, cross-store,
     * and cross-role isolation plus automatic restricted-field stripping.
     */
    public synchronized ArchiveQueryResult queryRecords(
            ArchivePrincipal principal,
            String orgId,
            String storeOrRegionId,
            String customerId,
            String stageFilter
    ) {
        String denial = checkAccess(principal, orgId, storeOrRegionId, customerId, stageFilter);
        if (denial != null) {
            auditLedger.append("ARCHIVE_READ_DENIED", Map.of(
                    "principal", principal == null ? "ANONYMOUS" : principal.principalId,
                    "target_org", String.valueOf(orgId),
                    "target_store_or_region", String.valueOf(storeOrRegionId),
                    "target_customer", String.valueOf(customerId),
                    "reason", denial
            ));
            return new ArchiveQueryResult(false, List.of(denial), List.of());
        }

        RoleArchivePermission perm = ROLE_PERMISSIONS.get(principal.role.toLowerCase(Locale.ROOT));
        List<Map<String, Object>> filtered = new ArrayList<>();
        for (ArchiveRecord rec : allRecords) {
            if (!rec.orgId.equals(orgId)
                    || !rec.storeOrRegionId.equals(storeOrRegionId)
                    || !rec.customerId.equals(customerId)) {
                continue;
            }
            if (stageFilter != null && !stageFilter.isBlank() && !rec.stage.equalsIgnoreCase(stageFilter)) {
                continue;
            }
            if (!perm.allowedStages.contains("*") && !perm.allowedStages.contains(rec.stage)) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> stripped = (Map<String, Object>) stripRestricted(rec.payload, perm.restrictedFields);
            filtered.add(rec.toMap(stripped));
        }

        auditLedger.append("ARCHIVE_READ_ALLOWED", Map.of(
                "principal", principal.principalId,
                "role", principal.role,
                "customer_id", customerId,
                "returned_count", filtered.size()
        ));
        return new ArchiveQueryResult(true, List.of(), filtered);
    }

    /**
     * Audits multi-hop handover completeness, parent lineage integrity, version hash chains,
     * and the append-only audit ledger.
     */
    public synchronized CompletenessAuditReport auditCompleteness(
            String orgId,
            String storeOrRegionId,
            String customerId,
            List<String> requiredStages
    ) {
        Set<String> presentSet = new LinkedHashSet<>();
        List<ArchiveRecord> entityRecords = new ArrayList<>();
        for (ArchiveRecord rec : allRecords) {
            if (rec.orgId.equals(orgId)
                    && rec.storeOrRegionId.equals(storeOrRegionId)
                    && rec.customerId.equals(customerId)) {
                entityRecords.add(rec);
                presentSet.add(rec.stage);
            }
        }
        List<String> missing = new ArrayList<>();
        for (String req : requiredStages) {
            if (!presentSet.contains(req.toLowerCase(Locale.ROOT))) {
                missing.add(req.toLowerCase(Locale.ROOT));
            }
        }
        List<String> orphaned = new ArrayList<>();
        for (ArchiveRecord rec : entityRecords) {
            if (rec.parentRecordId != null && !rec.parentRecordId.isBlank()
                    && !recordById.containsKey(rec.parentRecordId)) {
                orphaned.add(rec.recordId);
            }
        }
        boolean versionValid = verifyEntityVersionChains(orgId, storeOrRegionId, customerId);
        boolean auditValid = auditLedger.verify().valid;
        double ratio = requiredStages.isEmpty()
                ? 1.0
                : (double) (requiredStages.size() - missing.size()) / requiredStages.size();

        return new CompletenessAuditReport(
                orgId, storeOrRegionId, customerId, requiredStages,
                new ArrayList<>(presentSet), missing, ratio,
                entityRecords.size(), orphaned, versionValid, auditValid
        );
    }

    /**
     * Exports a role-filtered, restricted-field-stripped, PII-redacted multi-hop customer
     * handover dossier sealed with SHA-256.
     */
    public synchronized HandoverDossier buildHandoverDossier(
            ArchivePrincipal principal,
            String orgId,
            String storeOrRegionId,
            String customerId,
            PreModelPiiGateway piiGateway
    ) {
        ArchiveQueryResult qr = queryRecords(principal, orgId, storeOrRegionId, customerId, null);
        if (!qr.allowed) {
            return new HandoverDossier(
                    false, qr.reasons, orgId, storeOrRegionId, customerId,
                    principal == null ? "ANONYMOUS" : principal.role,
                    List.of(), 0, null, ""
            );
        }
        String piiSession = "dossier-" + orgId + "-" + storeOrRegionId + "-" + customerId;
        List<Map<String, Object>> redactedTimeline = new ArrayList<>(qr.records.size());
        int redactedCount = 0;

        for (Map<String, Object> recMap : qr.records) {
            Map<String, Object> copy = GuardCrypto.deepCopyMap(recMap);
            if (piiGateway != null) {
                @SuppressWarnings("unchecked")
                Map<String, Object> payload = (Map<String, Object>) copy.get("payload");
                PreModelPiiGateway.MapRedactionResult rr = piiGateway.redactMap(piiSession, payload);
                copy.put("payload", rr.redactedPayload);
                redactedCount += rr.entities.size();
            }
            redactedTimeline.add(copy);
        }

        Map<String, Object> sealBody = new LinkedHashMap<>();
        sealBody.put("org_id", orgId);
        sealBody.put("store_or_region_id", storeOrRegionId);
        sealBody.put("customer_id", customerId);
        sealBody.put("exported_for_role", principal.role);
        sealBody.put("timeline", redactedTimeline);
        String dossierHash = GuardCrypto.sha256Canonical(sealBody);

        auditLedger.append("HANDOVER_DOSSIER_EXPORTED", Map.of(
                "principal", principal.principalId,
                "role", principal.role,
                "customer_id", customerId,
                "redacted_entities", redactedCount,
                "dossier_sha256", dossierHash
        ));

        return new HandoverDossier(
                true, List.of(), orgId, storeOrRegionId, customerId,
                principal.role, redactedTimeline, redactedCount, piiSession, dossierHash
        );
    }

    private String checkAccess(
            ArchivePrincipal principal,
            String orgId,
            String storeOrRegionId,
            String customerId,
            String stage
    ) {
        if (principal == null || principal.role == null || principal.orgId == null) {
            return "Default-deny: missing authenticated archive principal";
        }
        RoleArchivePermission perm = ROLE_PERMISSIONS.get(principal.role.toLowerCase(Locale.ROOT));
        if (perm == null) {
            return "Cross-role denial: unknown archive role '" + principal.role + "'";
        }
        if (!principal.orgId.equals(orgId)) {
            return "Cross-org denial: principal org '" + principal.orgId + "' != '" + orgId + "'";
        }
        if (!perm.crossStoreAllowed && !principal.storeOrRegionId.equals(storeOrRegionId)) {
            return "Cross-store/region denial: principal scope '" + principal.storeOrRegionId
                    + "' != '" + storeOrRegionId + "'";
        }
        if (perm.customerSelfOnly && (principal.customerId == null || !principal.customerId.equals(customerId))) {
            return "Customer self-only denial: principal customer '" + principal.customerId
                    + "' != '" + customerId + "'";
        }
        if (stage != null && !stage.isBlank()) {
            String lowerStage = stage.toLowerCase(Locale.ROOT);
            if (!perm.allowedStages.contains("*") && !perm.allowedStages.contains(lowerStage)) {
                return "Cross-role stage denial: role '" + principal.role + "' cannot access stage '" + stage + "'";
            }
        }
        return null;
    }

    private boolean verifyEntityVersionChains(String orgId, String storeOrRegionId, String customerId) {
        String prefix = orgId + "|" + storeOrRegionId + "|" + customerId + "|";
        for (Map.Entry<String, List<ArchiveRecord>> entry : stageChains.entrySet()) {
            if (!entry.getKey().startsWith(prefix)) {
                continue;
            }
            String expectedPrev = GuardCrypto.GENESIS_HASH;
            int expectedVer = 1;
            for (ArchiveRecord rec : entry.getValue()) {
                if (rec.version != expectedVer) {
                    return false;
                }
                if (!GuardCrypto.constantTimeEquals(rec.prevVersionHash, expectedPrev)) {
                    return false;
                }
                String recomputedContent = GuardCrypto.sha256Canonical(rec.payload);
                if (!GuardCrypto.constantTimeEquals(rec.contentHash, recomputedContent)) {
                    return false;
                }
                String recomputedRecord = computeRecordHash(
                        rec.recordId, rec.orgId, rec.storeOrRegionId, rec.customerId, rec.actorRole,
                        rec.stage, rec.version, rec.parentRecordId, rec.contentHash, rec.prevVersionHash, rec.createdAt
                );
                if (!GuardCrypto.constantTimeEquals(rec.recordHash, recomputedRecord)) {
                    return false;
                }
                expectedPrev = rec.recordHash;
                expectedVer++;
            }
        }
        return true;
    }

    private static String computeRecordHash(
            String recordId,
            String orgId,
            String storeOrRegionId,
            String customerId,
            String actorRole,
            String stage,
            int version,
            String parentRecordId,
            String contentHash,
            String prevVersionHash,
            String createdAt
    ) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("record_id", recordId);
        body.put("org_id", orgId);
        body.put("store_or_region_id", storeOrRegionId);
        body.put("customer_id", customerId);
        body.put("actor_role", actorRole);
        body.put("stage", stage);
        body.put("version", version);
        body.put("parent_record_id", parentRecordId);
        body.put("content_hash", contentHash);
        body.put("prev_version_hash", prevVersionHash);
        body.put("created_at", createdAt);
        return GuardCrypto.sha256Canonical(body);
    }

    private static Object stripRestricted(Object node, Set<String> restrictedFields) {
        if (node == null || restrictedFields.isEmpty()) {
            return GuardCrypto.deepCopy(node);
        }
        if (node instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                String k = String.valueOf(e.getKey());
                if (!restrictedFields.contains(k.toLowerCase(Locale.ROOT))) {
                    out.put(k, stripRestricted(e.getValue(), restrictedFields));
                }
            }
            return out;
        }
        if (node instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object item : list) {
                out.add(stripRestricted(item, restrictedFields));
            }
            return out;
        }
        return node;
    }
}
