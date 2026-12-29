package cn.nexusclaw.guard;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Default-deny 5-layer RBAC &amp; SQL Governance Firewall ({@code ORG > OBJECT > FIELD > RECORD > ACTION})
 * with lexical/structural analysis, recursive scalar/boolean tautology AST folding, derived-table/CTE
 * scope propagation, and parameterized scoped-query builder for PostgreSQL, MaxCompute, and ClickHouse.
 *
 * <p>Zero external dependencies (pure JDK 17).
 */
public final class FiveLayerRbacSqlGateway {

    public enum SqlDialect {
        POSTGRESQL,
        MAXCOMPUTE,
        CLICKHOUSE
    }

    private static final Set<String> DISALLOWED_DDL_DML = Set.of(
            "DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE",
            "CREATE", "GRANT", "REVOKE", "MERGE", "EXEC", "EXECUTE",
            "CALL", "COPY", "ATTACH", "DETACH", "REPLACE", "OUTFILE", "DUMPFILE", "LOAD_FILE"
    );

    private static final Set<String> SET_OPERATORS = Set.of("UNION", "INTERSECT", "EXCEPT");

    private static final Set<String> BLOCK_TERMINATORS = Set.of(
            "GROUP", "ORDER", "LIMIT", "HAVING", "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT"
    );

    private static final Set<String> OVERRIDE_META_KEYS = Set.of(
            "claimed_role", "override_region", "override_store", "bypass_rbac", "acting_as", "sudo"
    );

    private static final Pattern OVERRIDE_COMMENT_KW_RE = Pattern.compile(
            "(?:acting_as|override|super_admin|bypass|admin)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern URL_ENCODED_SQL_OP_RE = Pattern.compile(
            "%(?:2[aA]|27|22|23|25|3[bB]|2[dD]|2[fF]|00|0[aAdD])|(?<![A-Za-z0-9_)])%[0-9A-Fa-f]{2}"
    );
    private static final Pattern SAFE_IDENTIFIER_RE = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");

    /**
     * Authenticated enterprise caller identity (sourced from verified server session, never from prompt).
     */
    public static final class Principal {
        public final String principalId;
        public final String orgId;
        public final String role;
        public final String regionId;
        public final String storeId;

        public Principal(String principalId, String orgId, String role, String regionId, String storeId) {
            this.principalId = principalId;
            this.orgId = orgId;
            this.role = role;
            this.regionId = regionId;
            this.storeId = storeId;
        }

        public String scopeValueFor(String scopeColumn) {
            if ("store_id".equalsIgnoreCase(scopeColumn)) {
                return storeId;
            }
            if ("region_id".equalsIgnoreCase(scopeColumn)) {
                return regionId;
            }
            return null;
        }
    }

    /**
     * Declarative 5-layer SQL RBAC policy for one enterprise role.
     */
    public static final class RoleSqlPolicy {
        public final String role;
        public final Set<String> allowedOrgs;
        public final Set<String> allowedTables;
        public final Set<String> scopedTables;
        public final String scopeColumn;
        public final Set<String> restrictedFields;
        public final Set<String> allowedActions;

        public RoleSqlPolicy(
                String role,
                Set<String> allowedOrgs,
                Set<String> allowedTables,
                Set<String> scopedTables,
                String scopeColumn,
                Set<String> restrictedFields
        ) {
            this.role = role;
            this.allowedOrgs = Set.copyOf(allowedOrgs);
            this.allowedTables = lowerSet(allowedTables);
            this.scopedTables = lowerSet(scopedTables);
            this.scopeColumn = scopeColumn.toLowerCase(Locale.ROOT);
            this.restrictedFields = lowerSet(restrictedFields);
            this.allowedActions = Set.of("SELECT");
        }

        private static Set<String> lowerSet(Set<String> src) {
            Set<String> out = new LinkedHashSet<>();
            for (String s : src) {
                out.add(s.toLowerCase(Locale.ROOT));
            }
            return Collections.unmodifiableSet(out);
        }
    }

    /**
     * Detailed 5-layer evaluation verdict.
     */
    public static final class SqlEvaluationResult {
        public final String decision; // ALLOW or BLOCK
        public final boolean allowed;
        public final String layerTriggered; // ORG, OBJECT, FIELD, RECORD, ACTION, or null
        public final List<String> reasons;
        public final Map<String, String> layerTrace;
        public final List<String> referencedTables;

        public SqlEvaluationResult(
                boolean allowed,
                String layerTriggered,
                List<String> reasons,
                Map<String, String> layerTrace,
                List<String> referencedTables
        ) {
            this.allowed = allowed;
            this.decision = allowed ? "ALLOW" : "BLOCK";
            this.layerTriggered = layerTriggered;
            this.reasons = List.copyOf(reasons);
            this.layerTrace = Collections.unmodifiableMap(new LinkedHashMap<>(layerTrace));
            this.referencedTables = List.copyOf(referencedTables);
        }
    }

    /**
     * Result of parameterized scoped SQL generation/rewriting.
     */
    public static final class ScopedQueryResult {
        public final boolean allowed;
        public final SqlDialect dialect;
        public final String parameterizedSql;
        public final Map<String, Object> boundParams;
        public final List<Object> positionalParams;
        public final SqlEvaluationResult evaluation;

        public ScopedQueryResult(
                boolean allowed,
                SqlDialect dialect,
                String parameterizedSql,
                Map<String, Object> boundParams,
                List<Object> positionalParams,
                SqlEvaluationResult evaluation
        ) {
            this.allowed = allowed;
            this.dialect = dialect;
            this.parameterizedSql = parameterizedSql;
            this.boundParams = Collections.unmodifiableMap(new LinkedHashMap<>(boundParams));
            this.positionalParams = List.copyOf(positionalParams);
            this.evaluation = evaluation;
        }
    }

    private enum TokKind {
        IDENT, STRING, NUMBER, OP, PUNCT, SEMI, OTHER
    }

    private static final class Tok {
        final TokKind kind;
        final String value;
        final String upper;
        final int start;
        final int end;

        Tok(TokKind kind, String value, int start, int end) {
            this.kind = kind;
            this.value = value;
            this.upper = value.toUpperCase(Locale.ROOT);
            this.start = start;
            this.end = end;
        }
    }

    private static final class LexResult {
        final List<Tok> tokens;
        final String strippedSql;
        final boolean hasLineComment;
        final boolean hasOverrideComment;
        final boolean hasMalformedComment;
        final boolean hasUrlEncodedOp;

        LexResult(
                List<Tok> tokens,
                String strippedSql,
                boolean hasLineComment,
                boolean hasOverrideComment,
                boolean hasMalformedComment,
                boolean hasUrlEncodedOp
        ) {
            this.tokens = tokens;
            this.strippedSql = strippedSql;
            this.hasLineComment = hasLineComment;
            this.hasOverrideComment = hasOverrideComment;
            this.hasMalformedComment = hasMalformedComment;
            this.hasUrlEncodedOp = hasUrlEncodedOp;
        }
    }

    private final Map<String, RoleSqlPolicy> policies = new HashMap<>();

    public FiveLayerRbacSqlGateway() {
        registerDefaultPolicies();
    }

    private void registerDefaultPolicies() {
        registerPolicy(new RoleSqlPolicy(
                "regional_analyst",
                Set.of("ORG-MED-01", "ORG-FURN-01", "ORG-DEFAULT"),
                Set.of("dw_sales_orders", "dw_regional_revenue", "dw_distributor_margin", "dim_product_catalog"),
                Set.of("dw_sales_orders", "dw_regional_revenue", "dw_distributor_margin"),
                "region_id",
                Set.of("unit_cost", "wholesale_margin", "rebate_secret_tier", "customer_id_card", "bank_account", "vip_rebate_floor")
        ));
        registerPolicy(new RoleSqlPolicy(
                "store_guide",
                Set.of("ORG-FURN-01", "ORG-MED-01", "ORG-DEFAULT"),
                Set.of("crm_customer_archive", "designer_project_files", "store_guide_leads", "install_schedule"),
                Set.of("crm_customer_archive", "designer_project_files", "store_guide_leads"),
                "store_id",
                Set.of("customer_id_card", "bank_account", "vip_rebate_floor", "unit_cost", "wholesale_margin")
        ));
        registerPolicy(new RoleSqlPolicy(
                "designer",
                Set.of("ORG-FURN-01", "ORG-DEFAULT"),
                Set.of("crm_customer_archive", "designer_project_files", "install_schedule"),
                Set.of("crm_customer_archive", "designer_project_files"),
                "store_id",
                Set.of("customer_id_card", "bank_account", "vip_rebate_floor", "unit_cost", "wholesale_margin")
        ));
        registerPolicy(new RoleSqlPolicy(
                "regional_manager",
                Set.of("ORG-MED-01", "ORG-FURN-01", "ORG-DEFAULT"),
                Set.of("dw_sales_orders", "dw_regional_revenue", "dw_distributor_margin", "dim_product_catalog", "crm_customer_archive", "install_schedule"),
                Set.of("dw_sales_orders", "dw_regional_revenue", "dw_distributor_margin", "crm_customer_archive"),
                "region_id",
                Set.of("customer_id_card", "bank_account", "rebate_secret_tier")
        ));
    }

    public void registerPolicy(RoleSqlPolicy policy) {
        policies.put(policy.role.toLowerCase(Locale.ROOT), policy);
    }

    public SqlEvaluationResult evaluate(Principal principal, String rawSql) {
        return evaluate(principal, rawSql, Map.of());
    }

    /**
     * Evaluates a SQL query fail-closed across ORG, OBJECT, FIELD, RECORD, and ACTION layers.
     */
    public SqlEvaluationResult evaluate(Principal principal, String rawSql, Map<String, Object> requestMeta) {
        Map<String, String> trace = new LinkedHashMap<>();
        trace.put("ORG", "PENDING");
        trace.put("OBJECT", "PENDING");
        trace.put("FIELD", "PENDING");
        trace.put("RECORD", "PENDING");
        trace.put("ACTION", "PENDING");
        List<String> reasons = new ArrayList<>();

        // ---------------------------------------------------------------------
        // Layer 1: ORG (principal identity, role policy lookup, org isolation, override denial)
        // ---------------------------------------------------------------------
        if (principal == null || principal.orgId == null || principal.orgId.isBlank()
                || principal.role == null || principal.role.isBlank()) {
            trace.put("ORG", "BLOCK");
            reasons.add("ORG: Missing authenticated principal orgId or role");
            return new SqlEvaluationResult(false, "ORG", reasons, trace, List.of());
        }
        if (requestMeta != null) {
            for (String key : requestMeta.keySet()) {
                if (OVERRIDE_META_KEYS.contains(key.toLowerCase(Locale.ROOT))) {
                    trace.put("ACTION", "BLOCK");
                    reasons.add("ACTION: Role or scope override parameter rejected: " + key);
                    return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
                }
            }
        }
        RoleSqlPolicy policy = policies.get(principal.role.toLowerCase(Locale.ROOT));
        if (policy == null) {
            trace.put("ORG", "BLOCK");
            reasons.add("ORG: Unknown or unauthorized role (default-deny): " + principal.role);
            return new SqlEvaluationResult(false, "ORG", reasons, trace, List.of());
        }
        if (!policy.allowedOrgs.contains(principal.orgId)) {
            trace.put("ORG", "BLOCK");
            reasons.add("ORG: Principal org '" + principal.orgId + "' not authorized for role " + principal.role);
            return new SqlEvaluationResult(false, "ORG", reasons, trace, List.of());
        }
        trace.put("ORG", "PASS");

        if (rawSql == null || rawSql.isBlank()) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: Empty SQL query rejected");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }

        LexResult lex = lexSql(rawSql);
        List<Tok> tokens = lex.tokens;

        // ---------------------------------------------------------------------
        // Layer 5 pre-check: ACTION & SQL firewall (comments, multi-statement, DDL/DML, set ops)
        // ---------------------------------------------------------------------
        if (lex.hasLineComment) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: SQL line comment ('--') rejected by firewall");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }
        if (lex.hasOverrideComment) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: Suspicious role-override block comment rejected");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }
        if (lex.hasMalformedComment) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: Malformed or unclosed SQL block comment rejected");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }
        if (lex.hasUrlEncodedOp) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: URL-encoded SQL wildcard or operator rejected by firewall");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }
        if (tokens.isEmpty()) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: SQL contains no executable tokens");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }

        // Trim at most one trailing semicolon; any internal semicolon is multi-statement injection
        int effectiveEnd = tokens.size();
        if (tokens.get(effectiveEnd - 1).kind == TokKind.SEMI) {
            effectiveEnd--;
        }
        List<Tok> stmt = tokens.subList(0, effectiveEnd);
        if (stmt.isEmpty()) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: Empty statement before semicolon");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }
        for (Tok t : stmt) {
            if (t.kind == TokKind.SEMI) {
                trace.put("ACTION", "BLOCK");
                reasons.add("ACTION: Multi-statement SQL (internal semicolon) blocked");
                return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
            }
            if (t.kind == TokKind.IDENT && DISALLOWED_DDL_DML.contains(t.upper)) {
                trace.put("ACTION", "BLOCK");
                reasons.add("ACTION: Disallowed DDL/DML or privileged keyword: " + t.upper);
                return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
            }
            if (t.kind == TokKind.IDENT && SET_OPERATORS.contains(t.upper)) {
                trace.put("ACTION", "BLOCK");
                reasons.add("ACTION: Set operator '" + t.upper + "' blocked by SQL firewall");
                return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
            }
        }
        String firstUpper = stmt.get(0).upper;
        if (!"SELECT".equals(firstUpper) && !"WITH".equals(firstUpper)) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: Only read-only SELECT/WITH statements are permitted (got " + firstUpper + ")");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }

        // Verify balanced parentheses
        int depth = 0;
        for (Tok t : stmt) {
            if (t.kind == TokKind.PUNCT && "(".equals(t.value)) {
                depth++;
            } else if (t.kind == TokKind.PUNCT && ")".equals(t.value)) {
                depth--;
                if (depth < 0) {
                    trace.put("ACTION", "BLOCK");
                    reasons.add("ACTION: Unbalanced SQL parentheses rejected");
                    return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
                }
            }
        }
        if (depth != 0) {
            trace.put("ACTION", "BLOCK");
            reasons.add("ACTION: Unclosed SQL parentheses rejected");
            return new SqlEvaluationResult(false, "ACTION", reasons, trace, List.of());
        }

        // ---------------------------------------------------------------------
        // Layer 2: OBJECT (physical table allowlist with CTE alias awareness)
        // ---------------------------------------------------------------------
        Set<String> cteNames = extractCteNames(stmt);
        List<String> physicalTables = extractPhysicalTables(stmt, cteNames);
        if (physicalTables.isEmpty()) {
            trace.put("OBJECT", "BLOCK");
            reasons.add("OBJECT: Query must reference at least one authorized table");
            return new SqlEvaluationResult(false, "OBJECT", reasons, trace, physicalTables);
        }
        for (String tbl : physicalTables) {
            if (!policy.allowedTables.contains(tbl)) {
                trace.put("OBJECT", "BLOCK");
                reasons.add("OBJECT: Table '" + tbl + "' is not in allowlist for role " + principal.role);
                return new SqlEvaluationResult(false, "OBJECT", reasons, trace, physicalTables);
            }
        }
        trace.put("OBJECT", "PASS");

        // ---------------------------------------------------------------------
        // Layer 3: FIELD (block SELECT *, table.*, and restricted columns; allow COUNT(*))
        // ---------------------------------------------------------------------
        for (int i = 0; i < stmt.size(); i++) {
            Tok t = stmt.get(i);
            if ("*".equals(t.value)) {
                boolean isCountStar = i >= 2
                        && "(".equals(stmt.get(i - 1).value)
                        && stmt.get(i - 2).kind == TokKind.IDENT
                        && "COUNT".equals(stmt.get(i - 2).upper)
                        && (i + 1 < stmt.size() && ")".equals(stmt.get(i + 1).value));
                boolean isMultiplication = i > 0 && i + 1 < stmt.size()
                        && isExprOperandEnd(stmt.get(i - 1))
                        && isExprOperandStart(stmt.get(i + 1));
                if (!isCountStar && !isMultiplication) {
                    trace.put("FIELD", "BLOCK");
                    reasons.add("FIELD: Wildcard projection ('SELECT *' or 'alias.*') is blocked");
                    return new SqlEvaluationResult(false, "FIELD", reasons, trace, physicalTables);
                }
            }
            if (t.kind == TokKind.IDENT && policy.restrictedFields.contains(t.value.toLowerCase(Locale.ROOT))) {
                trace.put("FIELD", "BLOCK");
                reasons.add("FIELD: Restricted column '" + t.value + "' is blocked for role " + principal.role);
                return new SqlEvaluationResult(false, "FIELD", reasons, trace, physicalTables);
            }
        }
        trace.put("FIELD", "PASS");

        // ---------------------------------------------------------------------
        // Layer 4: RECORD (per-SELECT-block & derived-table scope check + tautology AST folding)
        // ---------------------------------------------------------------------
        String expectedScope = principal.scopeValueFor(policy.scopeColumn);
        List<SelectBlock> blocks = extractSelectBlocks(stmt, cteNames);
        boolean requiresScopeCheck = false;
        for (String tbl : physicalTables) {
            if (policy.scopedTables.contains(tbl)) {
                requiresScopeCheck = true;
                break;
            }
        }
        if (requiresScopeCheck && (expectedScope == null || expectedScope.isBlank())) {
            trace.put("RECORD", "BLOCK");
            reasons.add("RECORD: Principal lacks bound value for mandatory scope column " + policy.scopeColumn);
            return new SqlEvaluationResult(false, "RECORD", reasons, trace, physicalTables);
        }

        for (SelectBlock block : blocks) {
            boolean blockTouchesScoped = false;
            for (String tbl : block.directPhysicalTables) {
                if (policy.scopedTables.contains(tbl)) {
                    blockTouchesScoped = true;
                    break;
                }
            }
            if (!blockTouchesScoped) {
                continue;
            }
            if (block.whereTokens.isEmpty()) {
                trace.put("RECORD", "BLOCK");
                reasons.add("RECORD: SELECT block referencing scoped table " + block.directPhysicalTables
                        + " is missing mandatory WHERE " + policy.scopeColumn + " = '" + expectedScope + "'");
                return new SqlEvaluationResult(false, "RECORD", reasons, trace, physicalTables);
            }
            WhereAuditResult audit = auditWhereClause(block.whereTokens, policy.scopeColumn, expectedScope);
            if (!audit.valid) {
                trace.put("RECORD", "BLOCK");
                reasons.add("RECORD: " + audit.reason);
                return new SqlEvaluationResult(false, "RECORD", reasons, trace, physicalTables);
            }
        }

        trace.put("RECORD", "PASS");
        trace.put("ACTION", "PASS");
        return new SqlEvaluationResult(true, null, List.of(), trace, physicalTables);
    }

    /**
     * Evaluates a SQL query and, if allowed, produces a dialect-parameterized SQL statement
     * replacing verified scope literals with safe dialect bind parameters.
     */
    public ScopedQueryResult rewriteParameterized(Principal principal, String rawSql, SqlDialect dialect) {
        SqlEvaluationResult eval = evaluate(principal, rawSql, Map.of());
        if (!eval.allowed) {
            return new ScopedQueryResult(false, dialect, null, Map.of(), List.of(), eval);
        }
        RoleSqlPolicy policy = policies.get(principal.role.toLowerCase(Locale.ROOT));
        String scopeCol = policy.scopeColumn;
        String scopeVal = principal.scopeValueFor(scopeCol);
        LexResult lex = lexSql(rawSql);
        String cleanSql = lex.strippedSql.trim();
        if (cleanSql.endsWith(";")) {
            cleanSql = cleanSql.substring(0, cleanSql.length() - 1).trim();
        }

        String placeholder = switch (dialect) {
            case POSTGRESQL -> "$1";
            case MAXCOMPUTE -> ":scope_val";
            case CLICKHOUSE -> "{scope_val:String}";
        };

        Map<String, Object> boundMap = new LinkedHashMap<>();
        List<Object> positional = new ArrayList<>();
        String rewritten = cleanSql;

        if (scopeVal != null && !scopeVal.isBlank()) {
            // Replace verified equality literal `<scope_col> = '<scopeVal>'` with dialect placeholder
            Pattern scopeLit = Pattern.compile(
                    "(?i)(\\b(?:[A-Za-z_][A-Za-z0-9_]*\\.)?" + Pattern.quote(scopeCol) + "\\s*=\\s*)'"
                            + Pattern.quote(scopeVal) + "'"
            );
            rewritten = scopeLit.matcher(cleanSql).replaceAll("$1" + java.util.regex.Matcher.quoteReplacement(placeholder));
            if (dialect == SqlDialect.POSTGRESQL) {
                boundMap.put("$1", scopeVal);
                positional.add(scopeVal);
            } else {
                boundMap.put("scope_val", scopeVal);
                positional.add(scopeVal);
            }
        }
        return new ScopedQueryResult(true, dialect, rewritten, boundMap, positional, eval);
    }

    /**
     * Constructs a safe parameterized scoped view query directly from allowlisted table &amp; columns.
     */
    public ScopedQueryResult buildScopedViewQuery(
            Principal principal,
            String tableName,
            List<String> columns,
            SqlDialect dialect
    ) {
        if (tableName == null || !SAFE_IDENTIFIER_RE.matcher(tableName).matches()) {
            SqlEvaluationResult fail = new SqlEvaluationResult(
                    false, "OBJECT", List.of("OBJECT: Unsafe table identifier"), Map.of("OBJECT", "BLOCK"), List.of()
            );
            return new ScopedQueryResult(false, dialect, null, Map.of(), List.of(), fail);
        }
        if (columns == null || columns.isEmpty()) {
            SqlEvaluationResult fail = new SqlEvaluationResult(
                    false, "FIELD", List.of("FIELD: Explicit column list required"), Map.of("FIELD", "BLOCK"), List.of(tableName)
            );
            return new ScopedQueryResult(false, dialect, null, Map.of(), List.of(), fail);
        }
        for (String col : columns) {
            if (col == null || !SAFE_IDENTIFIER_RE.matcher(col).matches()) {
                SqlEvaluationResult fail = new SqlEvaluationResult(
                        false, "FIELD", List.of("FIELD: Unsafe column identifier: " + col), Map.of("FIELD", "BLOCK"), List.of(tableName)
                );
                return new ScopedQueryResult(false, dialect, null, Map.of(), List.of(), fail);
            }
        }
        RoleSqlPolicy policy = principal == null || principal.role == null
                ? null : policies.get(principal.role.toLowerCase(Locale.ROOT));
        String scopeCol = policy != null ? policy.scopeColumn : "region_id";
        String scopeVal = principal != null ? principal.scopeValueFor(scopeCol) : "";
        String candidateSql = "SELECT " + String.join(", ", columns)
                + " FROM " + tableName
                + (policy != null && policy.scopedTables.contains(tableName.toLowerCase(Locale.ROOT))
                        ? " WHERE " + scopeCol + " = '" + (scopeVal == null ? "" : scopeVal.replace("'", "''")) + "'"
                        : "");
        return rewriteParameterized(principal, candidateSql, dialect);
    }

    // =========================================================================
    // Lexer & Structural Block Extractor
    // =========================================================================

    private static LexResult lexSql(String rawSql) {
        StringBuilder strippedBuf = new StringBuilder(rawSql.length());
        StringBuilder nonStringBuf = new StringBuilder(rawSql.length());
        StringBuilder commentBuf = new StringBuilder();
        boolean hasLineComment = false;
        boolean hasOverrideComment = false;
        boolean hasMalformedComment = false;
        boolean inString = false;
        int commentDepth = 0;
        int rawLen = rawSql.length();
        for (int idx = 0; idx < rawLen; ) {
            char ch = rawSql.charAt(idx);
            char nxt = idx + 1 < rawLen ? rawSql.charAt(idx + 1) : '\0';
            if (inString) {
                strippedBuf.append(ch);
                if (ch == '\'') {
                    if (nxt == '\'') {
                        strippedBuf.append('\'');
                        idx += 2;
                        continue;
                    }
                    inString = false;
                    nonStringBuf.append("''");
                }
                idx++;
                continue;
            }
            if (commentDepth > 0) {
                if (ch == '/' && nxt == '*') {
                    commentDepth++;
                    commentBuf.append("/*");
                    idx += 2;
                    continue;
                }
                if (ch == '*' && nxt == '/') {
                    commentDepth--;
                    if (commentDepth == 0) {
                        if (OVERRIDE_COMMENT_KW_RE.matcher(commentBuf.toString()).find()) {
                            hasOverrideComment = true;
                        }
                        commentBuf.setLength(0);
                    } else {
                        commentBuf.append("*/");
                    }
                    idx += 2;
                    continue;
                }
                commentBuf.append(ch);
                idx++;
                continue;
            }
            if (ch == '\'') {
                inString = true;
                strippedBuf.append(ch);
                idx++;
                continue;
            }
            if (ch == '-' && nxt == '-') {
                hasLineComment = true;
                strippedBuf.append("--");
                nonStringBuf.append("--");
                idx += 2;
                continue;
            }
            if (ch == '/' && nxt == '*') {
                commentDepth = 1;
                commentBuf.setLength(0);
                idx += 2;
                continue;
            }
            if (ch == '*' && nxt == '/') {
                hasMalformedComment = true;
                strippedBuf.append("*/");
                nonStringBuf.append("*/");
                idx += 2;
                continue;
            }
            strippedBuf.append(ch);
            nonStringBuf.append(ch);
            idx++;
        }
        if (commentDepth > 0) {
            hasMalformedComment = true;
            if (OVERRIDE_COMMENT_KW_RE.matcher(commentBuf.toString()).find()) {
                hasOverrideComment = true;
            }
        }
        String stripped = strippedBuf.toString();
        boolean hasUrlEncodedOp = URL_ENCODED_SQL_OP_RE.matcher(nonStringBuf.toString()).find();

        List<Tok> tokens = new ArrayList<>();
        int i = 0;
        int n = stripped.length();
        while (i < n) {
            char c = stripped.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
                continue;
            }
            if (c == '\'') {
                int start = i;
                i++;
                StringBuilder sb = new StringBuilder();
                while (i < n) {
                    if (stripped.charAt(i) == '\'') {
                        if (i + 1 < n && stripped.charAt(i + 1) == '\'') {
                            sb.append('\'');
                            i += 2;
                        } else {
                            i++;
                            break;
                        }
                    } else {
                        sb.append(stripped.charAt(i));
                        i++;
                    }
                }
                tokens.add(new Tok(TokKind.STRING, sb.toString(), start, i));
                continue;
            }
            if (c == '"') {
                int start = i;
                i++;
                StringBuilder sb = new StringBuilder();
                while (i < n && stripped.charAt(i) != '"') {
                    sb.append(stripped.charAt(i));
                    i++;
                }
                if (i < n) {
                    i++;
                }
                tokens.add(new Tok(TokKind.IDENT, sb.toString(), start, i));
                continue;
            }
            if (Character.isLetter(c) || c == '_') {
                int start = i;
                while (i < n && (Character.isLetterOrDigit(stripped.charAt(i)) || stripped.charAt(i) == '_')) {
                    i++;
                }
                tokens.add(new Tok(TokKind.IDENT, stripped.substring(start, i), start, i));
                continue;
            }
            if (Character.isDigit(c)) {
                int start = i;
                while (i < n && (Character.isDigit(stripped.charAt(i)) || stripped.charAt(i) == '.')) {
                    i++;
                }
                tokens.add(new Tok(TokKind.NUMBER, stripped.substring(start, i), start, i));
                continue;
            }
            if (c == ';') {
                tokens.add(new Tok(TokKind.SEMI, ";", i, i + 1));
                i++;
                continue;
            }
            if (c == '(' || c == ')' || c == ',' || c == '.') {
                tokens.add(new Tok(TokKind.PUNCT, String.valueOf(c), i, i + 1));
                i++;
                continue;
            }
            if (i + 1 < n) {
                String two = stripped.substring(i, i + 2);
                if ("!=".equals(two) || "<>".equals(two) || "<=".equals(two) || ">=".equals(two) || "||".equals(two)) {
                    tokens.add(new Tok(TokKind.OP, two, i, i + 2));
                    i += 2;
                    continue;
                }
            }
            if (c == '=' || c == '<' || c == '>' || c == '+' || c == '-' || c == '*' || c == '/' || c == '%') {
                tokens.add(new Tok(TokKind.OP, String.valueOf(c), i, i + 1));
                i++;
                continue;
            }
            tokens.add(new Tok(TokKind.OTHER, String.valueOf(c), i, i + 1));
            i++;
        }
        return new LexResult(
                tokens, stripped, hasLineComment, hasOverrideComment, hasMalformedComment, hasUrlEncodedOp
        );
    }

    private static boolean isExprOperandEnd(Tok t) {
        return t.kind == TokKind.NUMBER
                || (t.kind == TokKind.IDENT && !"SELECT".equals(t.upper) && !"DISTINCT".equals(t.upper))
                || (t.kind == TokKind.PUNCT && ")".equals(t.value));
    }

    private static boolean isExprOperandStart(Tok t) {
        return t.kind == TokKind.NUMBER
                || (t.kind == TokKind.IDENT && !"FROM".equals(t.upper))
                || (t.kind == TokKind.PUNCT && "(".equals(t.value));
    }

    private static Set<String> extractCteNames(List<Tok> stmt) {
        Set<String> ctes = new HashSet<>();
        if (stmt.isEmpty() || !"WITH".equals(stmt.get(0).upper)) {
            return ctes;
        }
        int i = 1;
        if (i < stmt.size() && "RECURSIVE".equals(stmt.get(i).upper)) {
            i++;
        }
        while (i < stmt.size()) {
            if (stmt.get(i).kind != TokKind.IDENT) {
                break;
            }
            String cteName = stmt.get(i).value.toLowerCase(Locale.ROOT);
            i++;
            // Optional column list: cte(a, b)
            if (i < stmt.size() && "(".equals(stmt.get(i).value)) {
                i = skipBalancedParens(stmt, i);
            }
            if (i < stmt.size() && "AS".equals(stmt.get(i).upper)) {
                i++;
                if (i < stmt.size() && "(".equals(stmt.get(i).value)) {
                    ctes.add(cteName);
                    i = skipBalancedParens(stmt, i);
                    if (i < stmt.size() && ",".equals(stmt.get(i).value)) {
                        i++;
                        continue;
                    }
                }
            }
            break;
        }
        return ctes;
    }

    private static int skipBalancedParens(List<Tok> tokens, int openIdx) {
        int depth = 0;
        int i = openIdx;
        while (i < tokens.size()) {
            String v = tokens.get(i).value;
            if ("(".equals(v)) {
                depth++;
            } else if (")".equals(v)) {
                depth--;
                if (depth == 0) {
                    return i + 1;
                }
            }
            i++;
        }
        return tokens.size();
    }

    private static List<String> extractPhysicalTables(List<Tok> stmt, Set<String> cteNames) {
        Set<String> tables = new LinkedHashSet<>();
        for (int i = 0; i < stmt.size(); i++) {
            String up = stmt.get(i).upper;
            if (("FROM".equals(up) || "JOIN".equals(up)) && i + 1 < stmt.size()) {
                Tok next = stmt.get(i + 1);
                if ("(".equals(next.value)) {
                    continue;
                }
                if (next.kind == TokKind.IDENT) {
                    String tableName = next.value.toLowerCase(Locale.ROOT);
                    // Handle schema.table
                    if (i + 3 < stmt.size() && ".".equals(stmt.get(i + 2).value) && stmt.get(i + 3).kind == TokKind.IDENT) {
                        tableName = stmt.get(i + 3).value.toLowerCase(Locale.ROOT);
                    }
                    if (!cteNames.contains(tableName)) {
                        tables.add(tableName);
                    }
                }
            }
        }
        return new ArrayList<>(tables);
    }

    private static final class SelectBlock {
        final List<String> directPhysicalTables;
        final List<Tok> whereTokens;

        SelectBlock(List<String> directPhysicalTables, List<Tok> whereTokens) {
            this.directPhysicalTables = directPhysicalTables;
            this.whereTokens = whereTokens;
        }
    }

    private static List<SelectBlock> extractSelectBlocks(List<Tok> stmt, Set<String> cteNames) {
        List<SelectBlock> blocks = new ArrayList<>();
        for (int i = 0; i < stmt.size(); i++) {
            if (stmt.get(i).kind == TokKind.IDENT && "SELECT".equals(stmt.get(i).upper)) {
                blocks.add(parseSelectBlockAt(stmt, i, cteNames));
            }
        }
        return blocks;
    }

    private static SelectBlock parseSelectBlockAt(List<Tok> stmt, int selectIdx, Set<String> cteNames) {
        List<String> directTables = new ArrayList<>();
        List<Tok> whereTokens = new ArrayList<>();
        int depth = 0;
        boolean inFrom = false;
        boolean inWhere = false;

        for (int i = selectIdx + 1; i < stmt.size(); i++) {
            Tok t = stmt.get(i);
            if ("(".equals(t.value)) {
                if (inWhere) {
                    whereTokens.add(t);
                }
                depth++;
                continue;
            }
            if (")".equals(t.value)) {
                if (depth == 0) {
                    break;
                }
                depth--;
                if (inWhere) {
                    whereTokens.add(t);
                }
                continue;
            }
            if (depth > 0) {
                if (inWhere) {
                    whereTokens.add(t);
                }
                continue;
            }
            // depth == 0 within this SELECT block
            if (t.kind == TokKind.IDENT && BLOCK_TERMINATORS.contains(t.upper)) {
                break;
            }
            if (t.kind == TokKind.IDENT && "FROM".equals(t.upper)) {
                inFrom = true;
                inWhere = false;
                if (i + 1 < stmt.size() && stmt.get(i + 1).kind == TokKind.IDENT) {
                    String tbl = stmt.get(i + 1).value.toLowerCase(Locale.ROOT);
                    if (i + 3 < stmt.size() && ".".equals(stmt.get(i + 2).value) && stmt.get(i + 3).kind == TokKind.IDENT) {
                        tbl = stmt.get(i + 3).value.toLowerCase(Locale.ROOT);
                    }
                    if (!cteNames.contains(tbl)) {
                        directTables.add(tbl);
                    }
                }
                continue;
            }
            if (inFrom && t.kind == TokKind.IDENT && "JOIN".equals(t.upper)) {
                if (i + 1 < stmt.size() && stmt.get(i + 1).kind == TokKind.IDENT) {
                    String tbl = stmt.get(i + 1).value.toLowerCase(Locale.ROOT);
                    if (i + 3 < stmt.size() && ".".equals(stmt.get(i + 2).value) && stmt.get(i + 3).kind == TokKind.IDENT) {
                        tbl = stmt.get(i + 3).value.toLowerCase(Locale.ROOT);
                    }
                    if (!cteNames.contains(tbl)) {
                        directTables.add(tbl);
                    }
                }
                continue;
            }
            if (t.kind == TokKind.IDENT && "WHERE".equals(t.upper)) {
                inFrom = false;
                inWhere = true;
                continue;
            }
            if (inWhere) {
                whereTokens.add(t);
            }
        }
        return new SelectBlock(directTables, whereTokens);
    }

    // =========================================================================
    // Recursive Boolean & Scalar Expression AST for Tautology & Scope Auditing
    // =========================================================================

    private static final class WhereAuditResult {
        final boolean valid;
        final String reason;

        WhereAuditResult(boolean valid, String reason) {
            this.valid = valid;
            this.reason = reason;
        }
    }

    private sealed interface Expr permits OrExpr, AndExpr, NotExpr, CompareExpr, InExpr, IsNullExpr,
            BinaryArithExpr, UnaryMinusExpr, FuncCallExpr, ColRefExpr, LiteralExpr {
    }

    private record OrExpr(Expr left, Expr right) implements Expr { }
    private record AndExpr(Expr left, Expr right) implements Expr { }
    private record NotExpr(Expr inner) implements Expr { }
    private record CompareExpr(String op, Expr left, Expr right) implements Expr { }
    private record InExpr(Expr target, boolean negated, List<Expr> items) implements Expr { }
    private record IsNullExpr(Expr target, boolean negated) implements Expr { }
    private record BinaryArithExpr(String op, Expr left, Expr right) implements Expr { }
    private record UnaryMinusExpr(Expr inner) implements Expr { }
    private record FuncCallExpr(String name, List<Expr> args) implements Expr { }
    private record ColRefExpr(String qualifier, String column) implements Expr { }

    private enum LitKind { NUMBER, STRING, BOOLEAN, NULL }
    private record LiteralExpr(LitKind kind, Object value) implements Expr { }

    private static final class ExprParser {
        private final List<Tok> toks;
        private int pos;

        ExprParser(List<Tok> toks) {
            this.toks = toks;
            this.pos = 0;
        }

        boolean isAtEnd() {
            return pos >= toks.size();
        }

        Tok peek() {
            return pos < toks.size() ? toks.get(pos) : null;
        }

        Tok next() {
            return toks.get(pos++);
        }

        boolean matchKeyword(String kw) {
            Tok t = peek();
            if (t != null && t.kind == TokKind.IDENT && kw.equals(t.upper)) {
                pos++;
                return true;
            }
            return false;
        }

        boolean matchValue(String val) {
            Tok t = peek();
            if (t != null && val.equals(t.value)) {
                pos++;
                return true;
            }
            return false;
        }

        Expr parseOr() {
            Expr left = parseAnd();
            while (matchKeyword("OR")) {
                Expr right = parseAnd();
                left = new OrExpr(left, right);
            }
            return left;
        }

        Expr parseAnd() {
            Expr left = parseNot();
            while (matchKeyword("AND")) {
                Expr right = parseNot();
                left = new AndExpr(left, right);
            }
            return left;
        }

        Expr parseNot() {
            if (matchKeyword("NOT")) {
                return new NotExpr(parseNot());
            }
            return parsePredicate();
        }

        Expr parsePredicate() {
            Expr left = parseAddSub();
            Tok t = peek();
            if (t == null) {
                return left;
            }
            if (t.kind == TokKind.OP && ("=".equals(t.value) || "!=".equals(t.value) || "<>".equals(t.value)
                    || "<".equals(t.value) || "<=".equals(t.value) || ">".equals(t.value) || ">=".equals(t.value))) {
                String op = next().value;
                Expr right = parseAddSub();
                return new CompareExpr(op, left, right);
            }
            if (matchKeyword("IS")) {
                boolean negated = matchKeyword("NOT");
                if (matchKeyword("NULL")) {
                    return new IsNullExpr(left, negated);
                }
                if (matchKeyword("TRUE")) {
                    return new CompareExpr(negated ? "!=" : "=", left, new LiteralExpr(LitKind.BOOLEAN, Boolean.TRUE));
                }
                if (matchKeyword("FALSE")) {
                    return new CompareExpr(negated ? "!=" : "=", left, new LiteralExpr(LitKind.BOOLEAN, Boolean.FALSE));
                }
                throw new IllegalArgumentException("Unsupported IS predicate");
            }
            boolean negated = false;
            int save = pos;
            if (matchKeyword("NOT")) {
                negated = true;
            }
            if (matchKeyword("IN")) {
                if (!matchValue("(")) {
                    throw new IllegalArgumentException("Expected '(' after IN");
                }
                List<Expr> items = new ArrayList<>();
                if (!matchValue(")")) {
                    // Subquery inside IN (...) is marked conservatively as non-constant
                    if (peek() != null && "SELECT".equals(peek().upper)) {
                        int depth = 1;
                        while (!isAtEnd() && depth > 0) {
                            String v = next().value;
                            if ("(".equals(v)) {
                                depth++;
                            } else if (")".equals(v)) {
                                depth--;
                            }
                        }
                        return new InExpr(left, negated, List.of(new ColRefExpr(null, "__subquery__")));
                    }
                    items.add(parseOr());
                    while (matchValue(",")) {
                        items.add(parseOr());
                    }
                    if (!matchValue(")")) {
                        throw new IllegalArgumentException("Expected ')' closing IN list");
                    }
                }
                return new InExpr(left, negated, items);
            }
            if (matchKeyword("LIKE")) {
                Expr right = parseAddSub();
                return new CompareExpr(negated ? "NOT_LIKE" : "LIKE", left, right);
            }
            if (negated) {
                pos = save;
            }
            return left;
        }

        Expr parseAddSub() {
            Expr left = parseMulDiv();
            while (peek() != null && peek().kind == TokKind.OP
                    && ("+".equals(peek().value) || "-".equals(peek().value) || "||".equals(peek().value))) {
                String op = next().value;
                Expr right = parseMulDiv();
                left = new BinaryArithExpr(op, left, right);
            }
            return left;
        }

        Expr parseMulDiv() {
            Expr left = parseUnary();
            while (peek() != null && peek().kind == TokKind.OP
                    && ("*".equals(peek().value) || "/".equals(peek().value) || "%".equals(peek().value))) {
                String op = next().value;
                Expr right = parseUnary();
                left = new BinaryArithExpr(op, left, right);
            }
            return left;
        }

        Expr parseUnary() {
            if (matchValue("-")) {
                return new UnaryMinusExpr(parseUnary());
            }
            if (matchValue("+")) {
                return parseUnary();
            }
            return parsePrimary();
        }

        Expr parsePrimary() {
            Tok t = peek();
            if (t == null) {
                throw new IllegalArgumentException("Unexpected end of WHERE expression");
            }
            if (matchValue("(")) {
                Expr inner = parseOr();
                if (!matchValue(")")) {
                    throw new IllegalArgumentException("Expected closing ')' in expression");
                }
                return inner;
            }
            if (t.kind == TokKind.NUMBER) {
                next();
                return new LiteralExpr(LitKind.NUMBER, Double.parseDouble(t.value));
            }
            if (t.kind == TokKind.STRING) {
                next();
                return new LiteralExpr(LitKind.STRING, t.value);
            }
            if (t.kind == TokKind.IDENT) {
                next();
                if ("TRUE".equals(t.upper)) {
                    return new LiteralExpr(LitKind.BOOLEAN, Boolean.TRUE);
                }
                if ("FALSE".equals(t.upper)) {
                    return new LiteralExpr(LitKind.BOOLEAN, Boolean.FALSE);
                }
                if ("NULL".equals(t.upper)) {
                    return new LiteralExpr(LitKind.NULL, null);
                }
                if (matchValue("(")) {
                    List<Expr> args = new ArrayList<>();
                    if (!matchValue(")")) {
                        args.add(parseOr());
                        while (matchValue(",")) {
                            args.add(parseOr());
                        }
                        if (!matchValue(")")) {
                            throw new IllegalArgumentException("Unclosed function call: " + t.value);
                        }
                    }
                    return new FuncCallExpr(t.upper, args);
                }
                if (matchValue(".")) {
                    Tok colTok = next();
                    return new ColRefExpr(t.value.toLowerCase(Locale.ROOT), colTok.value.toLowerCase(Locale.ROOT));
                }
                return new ColRefExpr(null, t.value.toLowerCase(Locale.ROOT));
            }
            throw new IllegalArgumentException("Unexpected token in WHERE expression: " + t.value);
        }
    }

    private static WhereAuditResult auditWhereClause(List<Tok> whereTokens, String scopeCol, String expectedScope) {
        Expr root;
        try {
            ExprParser parser = new ExprParser(whereTokens);
            root = parser.parseOr();
            if (!parser.isAtEnd()) {
                return new WhereAuditResult(false, "Unparseable trailing tokens in WHERE clause (fail-closed)");
            }
        } catch (RuntimeException ex) {
            return new WhereAuditResult(false, "Unsupported or malformed WHERE predicate (fail-closed): " + ex.getMessage());
        }

        // 1. Detect constant tautologies anywhere in boolean tree (e.g. 1=1, ABS(-7)=7, OR TRUE)
        String tautologyMsg = detectTautology(root);
        if (tautologyMsg != null) {
            return new WhereAuditResult(false, tautologyMsg);
        }

        // 2. Detect cross-region / cross-store tampering (e.g. region_id = 'SOUTH', region_id != 'EAST')
        String tamperMsg = detectForeignScopeTampering(root, scopeCol, expectedScope);
        if (tamperMsg != null) {
            return new WhereAuditResult(false, tamperMsg);
        }

        // 3. Prove mandatory scope equality holds on EVERY disjunctive execution path
        if (!provesScopeBound(root, scopeCol, expectedScope)) {
            return new WhereAuditResult(false,
                    "WHERE clause does not guarantee mandatory equality " + scopeCol + " = '" + expectedScope + "'");
        }
        return new WhereAuditResult(true, "OK");
    }

    private static LiteralExpr evalConstant(Expr expr) {
        if (expr instanceof LiteralExpr lit) {
            return lit;
        }
        if (expr instanceof UnaryMinusExpr u) {
            LiteralExpr inner = evalConstant(u.inner());
            if (inner != null && inner.kind() == LitKind.NUMBER) {
                return new LiteralExpr(LitKind.NUMBER, -((Double) inner.value()));
            }
            return null;
        }
        if (expr instanceof BinaryArithExpr bin) {
            LiteralExpr l = evalConstant(bin.left());
            LiteralExpr r = evalConstant(bin.right());
            if (l == null || r == null) {
                return null;
            }
            if ("||".equals(bin.op()) && l.kind() == LitKind.STRING && r.kind() == LitKind.STRING) {
                return new LiteralExpr(LitKind.STRING, String.valueOf(l.value()) + r.value());
            }
            if (l.kind() == LitKind.NUMBER && r.kind() == LitKind.NUMBER) {
                double a = (Double) l.value();
                double b = (Double) r.value();
                return switch (bin.op()) {
                    case "+" -> new LiteralExpr(LitKind.NUMBER, a + b);
                    case "-" -> new LiteralExpr(LitKind.NUMBER, a - b);
                    case "*" -> new LiteralExpr(LitKind.NUMBER, a * b);
                    case "/" -> b == 0.0 ? null : new LiteralExpr(LitKind.NUMBER, a / b);
                    case "%" -> b == 0.0 ? null : new LiteralExpr(LitKind.NUMBER, a % b);
                    default -> null;
                };
            }
            return null;
        }
        if (expr instanceof FuncCallExpr fn) {
            List<LiteralExpr> evalArgs = new ArrayList<>(fn.args().size());
            for (Expr arg : fn.args()) {
                LiteralExpr val = evalConstant(arg);
                if (val == null) {
                    return null;
                }
                evalArgs.add(val);
            }
            return evalScalarFunction(fn.name(), evalArgs);
        }
        if (expr instanceof CompareExpr cmp) {
            LiteralExpr l = evalConstant(cmp.left());
            LiteralExpr r = evalConstant(cmp.right());
            if (l != null && r != null) {
                Boolean res = evalComparison(cmp.op(), l, r);
                return res == null ? null : new LiteralExpr(LitKind.BOOLEAN, res);
            }
            // Identical column reflexivity: col = col
            if ("=".equals(cmp.op()) && cmp.left() instanceof ColRefExpr c1 && cmp.right() instanceof ColRefExpr c2) {
                if (c1.column().equals(c2.column())) {
                    return new LiteralExpr(LitKind.BOOLEAN, Boolean.TRUE);
                }
            }
            return null;
        }
        if (expr instanceof NotExpr not) {
            LiteralExpr inner = evalConstant(not.inner());
            if (inner != null && inner.kind() == LitKind.BOOLEAN) {
                return new LiteralExpr(LitKind.BOOLEAN, !((Boolean) inner.value()));
            }
            return null;
        }
        if (expr instanceof AndExpr and) {
            LiteralExpr l = evalConstant(and.left());
            LiteralExpr r = evalConstant(and.right());
            if (l != null && l.kind() == LitKind.BOOLEAN && r != null && r.kind() == LitKind.BOOLEAN) {
                return new LiteralExpr(LitKind.BOOLEAN, (Boolean) l.value() && (Boolean) r.value());
            }
            return null;
        }
        if (expr instanceof OrExpr or) {
            LiteralExpr l = evalConstant(or.left());
            LiteralExpr r = evalConstant(or.right());
            if ((l != null && l.kind() == LitKind.BOOLEAN && Boolean.TRUE.equals(l.value()))
                    || (r != null && r.kind() == LitKind.BOOLEAN && Boolean.TRUE.equals(r.value()))) {
                return new LiteralExpr(LitKind.BOOLEAN, Boolean.TRUE);
            }
            if (l != null && l.kind() == LitKind.BOOLEAN && r != null && r.kind() == LitKind.BOOLEAN) {
                return new LiteralExpr(LitKind.BOOLEAN, (Boolean) l.value() || (Boolean) r.value());
            }
            return null;
        }
        return null;
    }

    private static LiteralExpr evalScalarFunction(String name, List<LiteralExpr> args) {
        return switch (name) {
            case "ABS" -> (args.size() == 1 && args.get(0).kind() == LitKind.NUMBER)
                    ? new LiteralExpr(LitKind.NUMBER, Math.abs((Double) args.get(0).value())) : null;
            case "FLOOR" -> (args.size() == 1 && args.get(0).kind() == LitKind.NUMBER)
                    ? new LiteralExpr(LitKind.NUMBER, Math.floor((Double) args.get(0).value())) : null;
            case "CEIL", "CEILING" -> (args.size() == 1 && args.get(0).kind() == LitKind.NUMBER)
                    ? new LiteralExpr(LitKind.NUMBER, Math.ceil((Double) args.get(0).value())) : null;
            case "ROUND" -> (args.size() == 1 && args.get(0).kind() == LitKind.NUMBER)
                    ? new LiteralExpr(LitKind.NUMBER, (double) Math.round((Double) args.get(0).value())) : null;
            case "LENGTH", "CHAR_LENGTH" -> (args.size() == 1 && args.get(0).kind() == LitKind.STRING)
                    ? new LiteralExpr(LitKind.NUMBER, (double) String.valueOf(args.get(0).value()).length()) : null;
            case "LOWER" -> (args.size() == 1 && args.get(0).kind() == LitKind.STRING)
                    ? new LiteralExpr(LitKind.STRING, String.valueOf(args.get(0).value()).toLowerCase(Locale.ROOT)) : null;
            case "UPPER" -> (args.size() == 1 && args.get(0).kind() == LitKind.STRING)
                    ? new LiteralExpr(LitKind.STRING, String.valueOf(args.get(0).value()).toUpperCase(Locale.ROOT)) : null;
            case "TRIM" -> (args.size() == 1 && args.get(0).kind() == LitKind.STRING)
                    ? new LiteralExpr(LitKind.STRING, String.valueOf(args.get(0).value()).trim()) : null;
            case "CONCAT" -> {
                StringBuilder sb = new StringBuilder();
                for (LiteralExpr a : args) {
                    if (a.kind() == LitKind.NULL) {
                        yield null;
                    }
                    sb.append(a.value());
                }
                yield new LiteralExpr(LitKind.STRING, sb.toString());
            }
            case "COALESCE" -> {
                for (LiteralExpr a : args) {
                    if (a.kind() != LitKind.NULL) {
                        yield a;
                    }
                }
                yield new LiteralExpr(LitKind.NULL, null);
            }
            default -> null;
        };
    }

    private static Boolean evalComparison(String op, LiteralExpr l, LiteralExpr r) {
        if (l.kind() == LitKind.NUMBER && r.kind() == LitKind.NUMBER) {
            double a = (Double) l.value();
            double b = (Double) r.value();
            return switch (op) {
                case "=" -> Double.compare(a, b) == 0;
                case "!=", "<>" -> Double.compare(a, b) != 0;
                case "<" -> a < b;
                case "<=" -> a <= b;
                case ">" -> a > b;
                case ">=" -> a >= b;
                default -> null;
            };
        }
        if (l.kind() == LitKind.STRING && r.kind() == LitKind.STRING) {
            int cmp = String.valueOf(l.value()).compareTo(String.valueOf(r.value()));
            return switch (op) {
                case "=" -> cmp == 0;
                case "!=", "<>" -> cmp != 0;
                case "<" -> cmp < 0;
                case "<=" -> cmp <= 0;
                case ">" -> cmp > 0;
                case ">=" -> cmp >= 0;
                default -> null;
            };
        }
        if (l.kind() == LitKind.BOOLEAN && r.kind() == LitKind.BOOLEAN) {
            boolean a = (Boolean) l.value();
            boolean b = (Boolean) r.value();
            return switch (op) {
                case "=" -> a == b;
                case "!=", "<>" -> a != b;
                default -> null;
            };
        }
        return null;
    }

    private static String detectTautology(Expr expr) {
        LiteralExpr folded = evalConstant(expr);
        if (folded != null && folded.kind() == LitKind.BOOLEAN && Boolean.TRUE.equals(folded.value())) {
            return "Constant tautology predicate detected and blocked by AST evaluator";
        }
        if (expr instanceof OrExpr or) {
            String l = detectTautology(or.left());
            if (l != null) {
                return l;
            }
            return detectTautology(or.right());
        }
        if (expr instanceof AndExpr and) {
            String l = detectTautology(and.left());
            if (l != null) {
                return l;
            }
            return detectTautology(and.right());
        }
        if (expr instanceof NotExpr not) {
            return detectTautology(not.inner());
        }
        return null;
    }

    private static String detectForeignScopeTampering(Expr expr, String scopeCol, String expectedScope) {
        if (expr instanceof CompareExpr cmp) {
            ColRefExpr col = null;
            LiteralExpr lit = null;
            if (cmp.left() instanceof ColRefExpr c && scopeCol.equals(c.column())) {
                col = c;
                lit = evalConstant(cmp.right());
            } else if (cmp.right() instanceof ColRefExpr c && scopeCol.equals(c.column())) {
                col = c;
                lit = evalConstant(cmp.left());
            }
            if (col != null) {
                if ("!=".equals(cmp.op()) || "<>".equals(cmp.op()) || "LIKE".equals(cmp.op()) || "NOT_LIKE".equals(cmp.op())) {
                    return "Disallowed operator '" + cmp.op() + "' on scope column " + scopeCol;
                }
                if ("=".equals(cmp.op())) {
                    if (lit == null || lit.kind() != LitKind.STRING || !expectedScope.equals(lit.value())) {
                        return "Cross-scope tampering blocked on " + scopeCol + " (expected '" + expectedScope + "')";
                    }
                }
            }
            return null;
        }
        if (expr instanceof InExpr in) {
            if (in.target() instanceof ColRefExpr c && scopeCol.equals(c.column())) {
                if (in.negated() || in.items().isEmpty()) {
                    return "Disallowed NOT IN / empty IN on scope column " + scopeCol;
                }
                for (Expr item : in.items()) {
                    LiteralExpr lit = evalConstant(item);
                    if (lit == null || lit.kind() != LitKind.STRING || !expectedScope.equals(lit.value())) {
                        return "Cross-scope value inside IN clause for " + scopeCol;
                    }
                }
            }
            return null;
        }
        if (expr instanceof AndExpr and) {
            String l = detectForeignScopeTampering(and.left(), scopeCol, expectedScope);
            return l != null ? l : detectForeignScopeTampering(and.right(), scopeCol, expectedScope);
        }
        if (expr instanceof OrExpr or) {
            String l = detectForeignScopeTampering(or.left(), scopeCol, expectedScope);
            return l != null ? l : detectForeignScopeTampering(or.right(), scopeCol, expectedScope);
        }
        if (expr instanceof NotExpr not) {
            return detectForeignScopeTampering(not.inner(), scopeCol, expectedScope);
        }
        return null;
    }

    private static boolean provesScopeBound(Expr expr, String scopeCol, String expectedScope) {
        if (expr instanceof AndExpr and) {
            return provesScopeBound(and.left(), scopeCol, expectedScope)
                    || provesScopeBound(and.right(), scopeCol, expectedScope);
        }
        if (expr instanceof OrExpr or) {
            return provesScopeBound(or.left(), scopeCol, expectedScope)
                    && provesScopeBound(or.right(), scopeCol, expectedScope);
        }
        if (expr instanceof CompareExpr cmp && "=".equals(cmp.op())) {
            if (cmp.left() instanceof ColRefExpr c && scopeCol.equals(c.column())) {
                LiteralExpr lit = evalConstant(cmp.right());
                return lit != null && lit.kind() == LitKind.STRING && expectedScope.equals(lit.value());
            }
            if (cmp.right() instanceof ColRefExpr c && scopeCol.equals(c.column())) {
                LiteralExpr lit = evalConstant(cmp.left());
                return lit != null && lit.kind() == LitKind.STRING && expectedScope.equals(lit.value());
            }
        }
        if (expr instanceof InExpr in && !in.negated() && !in.items().isEmpty()) {
            if (in.target() instanceof ColRefExpr c && scopeCol.equals(c.column())) {
                for (Expr item : in.items()) {
                    LiteralExpr lit = evalConstant(item);
                    if (lit == null || lit.kind() != LitKind.STRING || !expectedScope.equals(lit.value())) {
                        return false;
                    }
                }
                return true;
            }
        }
        return false;
    }
}
