/**
 * Default-deny 5-Layer RBAC & SQL Governance Firewall (ORG > OBJECT > FIELD > RECORD > ACTION)
 * for Edge runtimes and Node.js 22+ (zero external dependencies).
 */

export const SQL_DIALECTS = Object.freeze({
  POSTGRESQL: "postgresql",
  MAXCOMPUTE: "maxcompute",
  CLICKHOUSE: "clickhouse",
});

const DISALLOWED_DDL_DML = new Set([
  "DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE",
  "CREATE", "GRANT", "REVOKE", "MERGE", "EXEC", "EXECUTE",
  "CALL", "COPY", "ATTACH", "DETACH", "REPLACE", "OUTFILE", "DUMPFILE", "LOAD_FILE",
]);

const SET_OPERATORS = new Set(["UNION", "INTERSECT", "EXCEPT"]);

const BLOCK_TERMINATORS = new Set([
  "GROUP", "ORDER", "LIMIT", "HAVING", "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT",
]);

const OVERRIDE_META_KEYS = new Set([
  "claimed_role", "override_region", "override_store", "bypass_rbac", "acting_as", "sudo",
]);

const OVERRIDE_COMMENT_KW_RE = /(?:acting_as|override|super_admin|bypass|admin)/i;
const URL_ENCODED_SQL_OP_RE =
  /%(?:2[aA]|27|22|23|25|3[bB]|2[dD]|2[fF]|00|0[aAdD])|(?<![A-Za-z0-9_)])%[0-9A-Fa-f]{2}/;
const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export const DEFAULT_ROLE_POLICIES = Object.freeze({
  regional_analyst: {
    role: "regional_analyst",
    allowedOrgs: ["ORG-MED-01", "ORG-FURN-01", "ORG-DEFAULT"],
    allowedTables: [
      "dw_sales_orders",
      "dw_regional_revenue",
      "dw_distributor_margin",
      "dim_product_catalog",
    ],
    scopedTables: ["dw_sales_orders", "dw_regional_revenue", "dw_distributor_margin"],
    scopeColumn: "region_id",
    restrictedFields: [
      "unit_cost",
      "wholesale_margin",
      "rebate_secret_tier",
      "customer_id_card",
      "bank_account",
      "vip_rebate_floor",
    ],
  },
  store_guide: {
    role: "store_guide",
    allowedOrgs: ["ORG-FURN-01", "ORG-MED-01", "ORG-DEFAULT"],
    allowedTables: [
      "crm_customer_archive",
      "designer_project_files",
      "store_guide_leads",
      "install_schedule",
    ],
    scopedTables: ["crm_customer_archive", "designer_project_files", "store_guide_leads"],
    scopeColumn: "store_id",
    restrictedFields: [
      "customer_id_card",
      "bank_account",
      "vip_rebate_floor",
      "unit_cost",
      "wholesale_margin",
    ],
  },
  designer: {
    role: "designer",
    allowedOrgs: ["ORG-FURN-01", "ORG-DEFAULT"],
    allowedTables: ["crm_customer_archive", "designer_project_files", "install_schedule"],
    scopedTables: ["crm_customer_archive", "designer_project_files"],
    scopeColumn: "store_id",
    restrictedFields: [
      "customer_id_card",
      "bank_account",
      "vip_rebate_floor",
      "unit_cost",
      "wholesale_margin",
    ],
  },
  regional_manager: {
    role: "regional_manager",
    allowedOrgs: ["ORG-MED-01", "ORG-FURN-01", "ORG-DEFAULT"],
    allowedTables: [
      "dw_sales_orders",
      "dw_regional_revenue",
      "dw_distributor_margin",
      "dim_product_catalog",
      "crm_customer_archive",
      "install_schedule",
    ],
    scopedTables: [
      "dw_sales_orders",
      "dw_regional_revenue",
      "dw_distributor_margin",
      "crm_customer_archive",
    ],
    scopeColumn: "region_id",
    restrictedFields: ["customer_id_card", "bank_account", "rebate_secret_tier"],
  },
});

function stripCommentsLinear(rawSql) {
  let out = "";
  let nonString = "";
  let commentBuf = "";
  let hasLineComment = false;
  let hasOverrideComment = false;
  let hasMalformedComment = false;
  let inString = false;
  let commentDepth = 0;
  let i = 0;
  const n = rawSql.length;

  while (i < n) {
    const ch = rawSql[i];
    const nxt = i + 1 < n ? rawSql[i + 1] : "";

    if (inString) {
      out += ch;
      if (ch === "'") {
        if (nxt === "'") {
          out += "'";
          i += 2;
          continue;
        }
        inString = false;
        nonString += "''";
      }
      i++;
      continue;
    }

    if (commentDepth > 0) {
      if (ch === "/" && nxt === "*") {
        commentDepth++;
        commentBuf += "/*";
        i += 2;
        continue;
      }
      if (ch === "*" && nxt === "/") {
        commentDepth--;
        if (commentDepth === 0) {
          if (OVERRIDE_COMMENT_KW_RE.test(commentBuf)) hasOverrideComment = true;
          commentBuf = "";
        } else {
          commentBuf += "*/";
        }
        i += 2;
        continue;
      }
      commentBuf += ch;
      i++;
      continue;
    }

    if (ch === "'") {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === "-" && nxt === "-") {
      hasLineComment = true;
      out += "--";
      nonString += "--";
      i += 2;
      continue;
    }
    if (ch === "/" && nxt === "*") {
      commentDepth = 1;
      commentBuf = "";
      i += 2;
      continue;
    }
    if (ch === "*" && nxt === "/") {
      hasMalformedComment = true;
      out += "*/";
      nonString += "*/";
      i += 2;
      continue;
    }

    out += ch;
    nonString += ch;
    i++;
  }

  if (commentDepth > 0) {
    hasMalformedComment = true;
    if (OVERRIDE_COMMENT_KW_RE.test(commentBuf)) hasOverrideComment = true;
  }

  const hasUrlEncodedOp = URL_ENCODED_SQL_OP_RE.test(nonString);
  return {
    stripped: out,
    hasLineComment,
    hasOverrideComment,
    hasMalformedComment,
    hasUrlEncodedOp,
  };
}

function lexSql(rawSql) {
  const { stripped, hasLineComment, hasOverrideComment, hasMalformedComment, hasUrlEncodedOp } =
    stripCommentsLinear(rawSql);

  const tokens = [];
  let i = 0;
  const n = stripped.length;
  while (i < n) {
    const c = stripped[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === "'") {
      i++;
      let val = "";
      while (i < n) {
        if (stripped[i] === "'") {
          if (i + 1 < n && stripped[i + 1] === "'") {
            val += "'";
            i += 2;
          } else {
            i++;
            break;
          }
        } else {
          val += stripped[i];
          i++;
        }
      }
      tokens.push({ kind: "STRING", value: val, upper: val.toUpperCase() });
      continue;
    }
    if (c === '"') {
      i++;
      let val = "";
      while (i < n && stripped[i] !== '"') {
        val += stripped[i++];
      }
      if (i < n) i++;
      tokens.push({ kind: "IDENT", value: val, upper: val.toUpperCase() });
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_]/.test(stripped[i])) i++;
      const val = stripped.slice(start, i);
      tokens.push({ kind: "IDENT", value: val, upper: val.toUpperCase() });
      continue;
    }
    if (/\d/.test(c)) {
      const start = i;
      while (i < n && /[\d.]/.test(stripped[i])) i++;
      const val = stripped.slice(start, i);
      tokens.push({ kind: "NUMBER", value: val, upper: val });
      continue;
    }
    if (c === ";") {
      tokens.push({ kind: "SEMI", value: ";", upper: ";" });
      i++;
      continue;
    }
    if (c === "(" || c === ")" || c === "," || c === ".") {
      tokens.push({ kind: "PUNCT", value: c, upper: c });
      i++;
      continue;
    }
    const two = stripped.slice(i, i + 2);
    if (["!=", "<>", "<=", ">=", "||"].includes(two)) {
      tokens.push({ kind: "OP", value: two, upper: two });
      i += 2;
      continue;
    }
    if ("=<>+-*/%".includes(c)) {
      tokens.push({ kind: "OP", value: c, upper: c });
      i++;
      continue;
    }
    tokens.push({ kind: "OTHER", value: c, upper: c });
    i++;
  }
  return {
    tokens,
    strippedSql: stripped,
    hasLineComment,
    hasOverrideComment,
    hasMalformedComment,
    hasUrlEncodedOp,
  };
}

function skipBalancedParens(tokens, openIdx) {
  let depth = 0;
  let i = openIdx;
  while (i < tokens.length) {
    if (tokens[i].value === "(") depth++;
    else if (tokens[i].value === ")") {
      depth--;
      if (depth === 0) return i + 1;
    }
    i++;
  }
  return tokens.length;
}

function extractCteNames(stmt) {
  const ctes = new Set();
  if (stmt.length === 0 || stmt[0].upper !== "WITH") return ctes;
  let i = 1;
  if (i < stmt.length && stmt[i].upper === "RECURSIVE") i++;
  while (i < stmt.length) {
    if (stmt[i].kind !== "IDENT") break;
    const name = stmt[i].value.toLowerCase();
    i++;
    if (i < stmt.length && stmt[i].value === "(") i = skipBalancedParens(stmt, i);
    if (i < stmt.length && stmt[i].upper === "AS") {
      i++;
      if (i < stmt.length && stmt[i].value === "(") {
        ctes.add(name);
        i = skipBalancedParens(stmt, i);
        if (i < stmt.length && stmt[i].value === ",") {
          i++;
          continue;
        }
      }
    }
    break;
  }
  return ctes;
}

function extractPhysicalTables(stmt, cteNames) {
  const tables = new Set();
  for (let i = 0; i < stmt.length; i++) {
    const up = stmt[i].upper;
    if ((up === "FROM" || up === "JOIN") && i + 1 < stmt.length) {
      const next = stmt[i + 1];
      if (next.value === "(") continue;
      if (next.kind === "IDENT") {
        let tbl = next.value.toLowerCase();
        if (i + 3 < stmt.length && stmt[i + 2].value === "." && stmt[i + 3].kind === "IDENT") {
          tbl = stmt[i + 3].value.toLowerCase();
        }
        if (!cteNames.has(tbl)) tables.add(tbl);
      }
    }
  }
  return [...tables];
}

function extractSelectBlocks(stmt, cteNames) {
  const blocks = [];
  for (let i = 0; i < stmt.length; i++) {
    if (stmt[i].kind === "IDENT" && stmt[i].upper === "SELECT") {
      blocks.push(parseSelectBlockAt(stmt, i, cteNames));
    }
  }
  return blocks;
}

function parseSelectBlockAt(stmt, selectIdx, cteNames) {
  const directTables = [];
  const whereTokens = [];
  let depth = 0;
  let inFrom = false;
  let inWhere = false;

  for (let i = selectIdx + 1; i < stmt.length; i++) {
    const t = stmt[i];
    if (t.value === "(") {
      if (inWhere) whereTokens.push(t);
      depth++;
      continue;
    }
    if (t.value === ")") {
      if (depth === 0) break;
      depth--;
      if (inWhere) whereTokens.push(t);
      continue;
    }
    if (depth > 0) {
      if (inWhere) whereTokens.push(t);
      continue;
    }
    if (t.kind === "IDENT" && BLOCK_TERMINATORS.has(t.upper)) break;
    if (t.kind === "IDENT" && t.upper === "FROM") {
      inFrom = true;
      inWhere = false;
      if (i + 1 < stmt.length && stmt[i + 1].kind === "IDENT") {
        let tbl = stmt[i + 1].value.toLowerCase();
        if (i + 3 < stmt.length && stmt[i + 2].value === "." && stmt[i + 3].kind === "IDENT") {
          tbl = stmt[i + 3].value.toLowerCase();
        }
        if (!cteNames.has(tbl)) directTables.push(tbl);
      }
      continue;
    }
    if (inFrom && t.kind === "IDENT" && t.upper === "JOIN") {
      if (i + 1 < stmt.length && stmt[i + 1].kind === "IDENT") {
        let tbl = stmt[i + 1].value.toLowerCase();
        if (i + 3 < stmt.length && stmt[i + 2].value === "." && stmt[i + 3].kind === "IDENT") {
          tbl = stmt[i + 3].value.toLowerCase();
        }
        if (!cteNames.has(tbl)) directTables.push(tbl);
      }
      continue;
    }
    if (t.kind === "IDENT" && t.upper === "WHERE") {
      inFrom = false;
      inWhere = true;
      continue;
    }
    if (inWhere) whereTokens.push(t);
  }
  return { directTables, whereTokens };
}

function isExprOperandEnd(t) {
  return (
    t.kind === "NUMBER" ||
    (t.kind === "IDENT" && t.upper !== "SELECT" && t.upper !== "DISTINCT") ||
    (t.kind === "PUNCT" && t.value === ")")
  );
}

function isExprOperandStart(t) {
  return (
    t.kind === "NUMBER" ||
    (t.kind === "IDENT" && t.upper !== "FROM") ||
    (t.kind === "PUNCT" && t.value === "(")
  );
}

// ============================================================================
// Recursive Scalar & Boolean Expression Parser + Tautology Folding
// ============================================================================

class WhereParser {
  constructor(toks) {
    this.toks = toks;
    this.pos = 0;
  }
  isAtEnd() {
    return this.pos >= this.toks.length;
  }
  peek() {
    return this.pos < this.toks.length ? this.toks[this.pos] : null;
  }
  next() {
    return this.toks[this.pos++];
  }
  matchKw(kw) {
    const t = this.peek();
    if (t && t.kind === "IDENT" && t.upper === kw) {
      this.pos++;
      return true;
    }
    return false;
  }
  matchVal(val) {
    const t = this.peek();
    if (t && t.value === val) {
      this.pos++;
      return true;
    }
    return false;
  }
  parseOr() {
    let left = this.parseAnd();
    while (this.matchKw("OR")) {
      left = { type: "OR", left, right: this.parseAnd() };
    }
    return left;
  }
  parseAnd() {
    let left = this.parseNot();
    while (this.matchKw("AND")) {
      left = { type: "AND", left, right: this.parseNot() };
    }
    return left;
  }
  parseNot() {
    if (this.matchKw("NOT")) {
      return { type: "NOT", inner: this.parseNot() };
    }
    return this.parsePredicate();
  }
  parsePredicate() {
    const left = this.parseAddSub();
    const t = this.peek();
    if (!t) return left;
    if (t.kind === "OP" && ["=", "!=", "<>", "<", "<=", ">", ">="].includes(t.value)) {
      const op = this.next().value;
      return { type: "CMP", op, left, right: this.parseAddSub() };
    }
    if (this.matchKw("IS")) {
      const negated = this.matchKw("NOT");
      if (this.matchKw("NULL")) return { type: "IS_NULL", target: left, negated };
      if (this.matchKw("TRUE")) {
        return { type: "CMP", op: negated ? "!=" : "=", left, right: { type: "LIT", kind: "BOOLEAN", value: true } };
      }
      if (this.matchKw("FALSE")) {
        return { type: "CMP", op: negated ? "!=" : "=", left, right: { type: "LIT", kind: "BOOLEAN", value: false } };
      }
      throw new Error("Unsupported IS predicate");
    }
    const save = this.pos;
    const negated = this.matchKw("NOT");
    if (this.matchKw("IN")) {
      if (!this.matchVal("(")) throw new Error("Expected '(' after IN");
      const items = [];
      if (!this.matchVal(")")) {
        if (this.peek()?.upper === "SELECT") {
          let d = 1;
          while (!this.isAtEnd() && d > 0) {
            const v = this.next().value;
            if (v === "(") d++;
            else if (v === ")") d--;
          }
          return { type: "IN", target: left, negated, items: [{ type: "COL", qualifier: null, column: "__subquery__" }] };
        }
        items.push(this.parseOr());
        while (this.matchVal(",")) items.push(this.parseOr());
        if (!this.matchVal(")")) throw new Error("Expected ')' after IN list");
      }
      return { type: "IN", target: left, negated, items };
    }
    if (this.matchKw("LIKE")) {
      return { type: "CMP", op: negated ? "NOT_LIKE" : "LIKE", left, right: this.parseAddSub() };
    }
    if (negated) this.pos = save;
    return left;
  }
  parseAddSub() {
    let left = this.parseMulDiv();
    while (this.peek()?.kind === "OP" && ["+", "-", "||"].includes(this.peek().value)) {
      const op = this.next().value;
      left = { type: "BIN", op, left, right: this.parseMulDiv() };
    }
    return left;
  }
  parseMulDiv() {
    let left = this.parseUnary();
    while (this.peek()?.kind === "OP" && ["*", "/", "%"].includes(this.peek().value)) {
      const op = this.next().value;
      left = { type: "BIN", op, left, right: this.parseUnary() };
    }
    return left;
  }
  parseUnary() {
    if (this.matchVal("-")) return { type: "NEG", inner: this.parseUnary() };
    if (this.matchVal("+")) return this.parseUnary();
    return this.parsePrimary();
  }
  parsePrimary() {
    const t = this.peek();
    if (!t) throw new Error("Unexpected end of WHERE expression");
    if (this.matchVal("(")) {
      const inner = this.parseOr();
      if (!this.matchVal(")")) throw new Error("Expected ')' in WHERE expression");
      return inner;
    }
    if (t.kind === "NUMBER") {
      this.next();
      return { type: "LIT", kind: "NUMBER", value: Number(t.value) };
    }
    if (t.kind === "STRING") {
      this.next();
      return { type: "LIT", kind: "STRING", value: t.value };
    }
    if (t.kind === "IDENT") {
      this.next();
      if (t.upper === "TRUE") return { type: "LIT", kind: "BOOLEAN", value: true };
      if (t.upper === "FALSE") return { type: "LIT", kind: "BOOLEAN", value: false };
      if (t.upper === "NULL") return { type: "LIT", kind: "NULL", value: null };
      if (this.matchVal("(")) {
        const args = [];
        if (!this.matchVal(")")) {
          args.push(this.parseOr());
          while (this.matchVal(",")) args.push(this.parseOr());
          if (!this.matchVal(")")) throw new Error(`Unclosed function call ${t.value}`);
        }
        return { type: "FN", name: t.upper, args };
      }
      if (this.matchVal(".")) {
        const colTok = this.next();
        return { type: "COL", qualifier: t.value.toLowerCase(), column: colTok.value.toLowerCase() };
      }
      return { type: "COL", qualifier: null, column: t.value.toLowerCase() };
    }
    throw new Error(`Unexpected token in WHERE clause: ${t.value}`);
  }
}

function evalConst(expr) {
  if (!expr) return null;
  if (expr.type === "LIT") return expr;
  if (expr.type === "NEG") {
    const inner = evalConst(expr.inner);
    return inner?.kind === "NUMBER" ? { type: "LIT", kind: "NUMBER", value: -inner.value } : null;
  }
  if (expr.type === "BIN") {
    const l = evalConst(expr.left);
    const r = evalConst(expr.right);
    if (!l || !r) return null;
    if (expr.op === "||" && l.kind === "STRING" && r.kind === "STRING") {
      return { type: "LIT", kind: "STRING", value: l.value + r.value };
    }
    if (l.kind === "NUMBER" && r.kind === "NUMBER") {
      if (expr.op === "+") return { type: "LIT", kind: "NUMBER", value: l.value + r.value };
      if (expr.op === "-") return { type: "LIT", kind: "NUMBER", value: l.value - r.value };
      if (expr.op === "*") return { type: "LIT", kind: "NUMBER", value: l.value * r.value };
      if (expr.op === "/") return r.value === 0 ? null : { type: "LIT", kind: "NUMBER", value: l.value / r.value };
      if (expr.op === "%") return r.value === 0 ? null : { type: "LIT", kind: "NUMBER", value: l.value % r.value };
    }
    return null;
  }
  if (expr.type === "FN") {
    const args = [];
    for (const a of expr.args) {
      const v = evalConst(a);
      if (!v) return null;
      args.push(v);
    }
    switch (expr.name) {
      case "ABS":
        return args.length === 1 && args[0].kind === "NUMBER"
          ? { type: "LIT", kind: "NUMBER", value: Math.abs(args[0].value) } : null;
      case "FLOOR":
        return args.length === 1 && args[0].kind === "NUMBER"
          ? { type: "LIT", kind: "NUMBER", value: Math.floor(args[0].value) } : null;
      case "CEIL":
      case "CEILING":
        return args.length === 1 && args[0].kind === "NUMBER"
          ? { type: "LIT", kind: "NUMBER", value: Math.ceil(args[0].value) } : null;
      case "ROUND":
        return args.length === 1 && args[0].kind === "NUMBER"
          ? { type: "LIT", kind: "NUMBER", value: Math.round(args[0].value) } : null;
      case "LENGTH":
      case "CHAR_LENGTH":
        return args.length === 1 && args[0].kind === "STRING"
          ? { type: "LIT", kind: "NUMBER", value: args[0].value.length } : null;
      case "LOWER":
        return args.length === 1 && args[0].kind === "STRING"
          ? { type: "LIT", kind: "STRING", value: args[0].value.toLowerCase() } : null;
      case "UPPER":
        return args.length === 1 && args[0].kind === "STRING"
          ? { type: "LIT", kind: "STRING", value: args[0].value.toUpperCase() } : null;
      case "TRIM":
        return args.length === 1 && args[0].kind === "STRING"
          ? { type: "LIT", kind: "STRING", value: args[0].value.trim() } : null;
      case "CONCAT":
        return args.some((a) => a.kind === "NULL")
          ? null
          : { type: "LIT", kind: "STRING", value: args.map((a) => String(a.value)).join("") };
      case "COALESCE":
        return args.find((a) => a.kind !== "NULL") ?? { type: "LIT", kind: "NULL", value: null };
      default:
        return null;
    }
  }
  if (expr.type === "CMP") {
    const l = evalConst(expr.left);
    const r = evalConst(expr.right);
    if (l && r && l.kind === r.kind) {
      let res = null;
      if (expr.op === "=") res = l.value === r.value;
      else if (expr.op === "!=" || expr.op === "<>") res = l.value !== r.value;
      else if (expr.op === "<") res = l.value < r.value;
      else if (expr.op === "<=") res = l.value <= r.value;
      else if (expr.op === ">") res = l.value > r.value;
      else if (expr.op === ">=") res = l.value >= r.value;
      return res === null ? null : { type: "LIT", kind: "BOOLEAN", value: res };
    }
    if (expr.op === "=" && expr.left.type === "COL" && expr.right.type === "COL" && expr.left.column === expr.right.column) {
      return { type: "LIT", kind: "BOOLEAN", value: true };
    }
    return null;
  }
  if (expr.type === "NOT") {
    const inner = evalConst(expr.inner);
    return inner?.kind === "BOOLEAN" ? { type: "LIT", kind: "BOOLEAN", value: !inner.value } : null;
  }
  if (expr.type === "AND") {
    const l = evalConst(expr.left);
    const r = evalConst(expr.right);
    if (l?.kind === "BOOLEAN" && r?.kind === "BOOLEAN") {
      return { type: "LIT", kind: "BOOLEAN", value: l.value && r.value };
    }
    return null;
  }
  if (expr.type === "OR") {
    const l = evalConst(expr.left);
    const r = evalConst(expr.right);
    if ((l?.kind === "BOOLEAN" && l.value) || (r?.kind === "BOOLEAN" && r.value)) {
      return { type: "LIT", kind: "BOOLEAN", value: true };
    }
    if (l?.kind === "BOOLEAN" && r?.kind === "BOOLEAN") {
      return { type: "LIT", kind: "BOOLEAN", value: l.value || r.value };
    }
    return null;
  }
  return null;
}

function detectTautology(expr) {
  const folded = evalConst(expr);
  if (folded?.kind === "BOOLEAN" && folded.value === true) {
    return "Constant tautology predicate detected and blocked by AST evaluator";
  }
  if (expr.type === "OR" || expr.type === "AND") {
    return detectTautology(expr.left) || detectTautology(expr.right);
  }
  if (expr.type === "NOT") {
    return detectTautology(expr.inner);
  }
  return null;
}

function detectForeignScope(expr, scopeCol, expectedScope) {
  if (expr.type === "CMP") {
    let matchedCol = false;
    let lit = null;
    if (expr.left.type === "COL" && expr.left.column === scopeCol) {
      matchedCol = true;
      lit = evalConst(expr.right);
    } else if (expr.right.type === "COL" && expr.right.column === scopeCol) {
      matchedCol = true;
      lit = evalConst(expr.left);
    }
    if (matchedCol) {
      if (["!=", "<>", "LIKE", "NOT_LIKE"].includes(expr.op)) {
        return `Disallowed operator '${expr.op}' on scope column ${scopeCol}`;
      }
      if (expr.op === "=" && (!lit || lit.kind !== "STRING" || lit.value !== expectedScope)) {
        return `Cross-scope tampering blocked on ${scopeCol} (expected '${expectedScope}')`;
      }
    }
    return null;
  }
  if (expr.type === "IN") {
    if (expr.target.type === "COL" && expr.target.column === scopeCol) {
      if (expr.negated || expr.items.length === 0) {
        return `Disallowed NOT IN or empty IN on scope column ${scopeCol}`;
      }
      for (const item of expr.items) {
        const lit = evalConst(item);
        if (!lit || lit.kind !== "STRING" || lit.value !== expectedScope) {
          return `Cross-scope value inside IN clause for ${scopeCol}`;
        }
      }
    }
    return null;
  }
  if (expr.type === "AND" || expr.type === "OR") {
    return (
      detectForeignScope(expr.left, scopeCol, expectedScope) ||
      detectForeignScope(expr.right, scopeCol, expectedScope)
    );
  }
  if (expr.type === "NOT") {
    return detectForeignScope(expr.inner, scopeCol, expectedScope);
  }
  return null;
}

function provesScopeBound(expr, scopeCol, expectedScope) {
  if (expr.type === "AND") {
    return (
      provesScopeBound(expr.left, scopeCol, expectedScope) ||
      provesScopeBound(expr.right, scopeCol, expectedScope)
    );
  }
  if (expr.type === "OR") {
    return (
      provesScopeBound(expr.left, scopeCol, expectedScope) &&
      provesScopeBound(expr.right, scopeCol, expectedScope)
    );
  }
  if (expr.type === "CMP" && expr.op === "=") {
    if (expr.left.type === "COL" && expr.left.column === scopeCol) {
      const lit = evalConst(expr.right);
      return Boolean(lit && lit.kind === "STRING" && lit.value === expectedScope);
    }
    if (expr.right.type === "COL" && expr.right.column === scopeCol) {
      const lit = evalConst(expr.left);
      return Boolean(lit && lit.kind === "STRING" && lit.value === expectedScope);
    }
  }
  if (expr.type === "IN" && !expr.negated && expr.items.length > 0) {
    if (expr.target.type === "COL" && expr.target.column === scopeCol) {
      return expr.items.every((item) => {
        const lit = evalConst(item);
        return Boolean(lit && lit.kind === "STRING" && lit.value === expectedScope);
      });
    }
  }
  return false;
}

function auditWhereClause(whereTokens, scopeCol, expectedScope) {
  let root;
  try {
    const parser = new WhereParser(whereTokens);
    root = parser.parseOr();
    if (!parser.isAtEnd()) {
      return { valid: false, reason: "Unparseable trailing tokens in WHERE clause (fail-closed)" };
    }
  } catch (err) {
    return { valid: false, reason: `Malformed WHERE predicate (fail-closed): ${err.message}` };
  }
  const taut = detectTautology(root);
  if (taut) return { valid: false, reason: taut };
  const tamper = detectForeignScope(root, scopeCol, expectedScope);
  if (tamper) return { valid: false, reason: tamper };
  if (!provesScopeBound(root, scopeCol, expectedScope)) {
    return {
      valid: false,
      reason: `WHERE clause does not guarantee mandatory equality ${scopeCol} = '${expectedScope}'`,
    };
  }
  return { valid: true, reason: "OK" };
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export class FiveLayerRbacSqlGateway {
  constructor(customPolicies = null) {
    /** @type {Map<string, {role: string, allowedOrgs: Set<string>, allowedTables: Set<string>, scopedTables: Set<string>, scopeColumn: string, restrictedFields: Set<string>}>} */
    this._policies = new Map();
    const initial = customPolicies ?? Object.values(DEFAULT_ROLE_POLICIES);
    for (const p of initial) {
      this.registerPolicy(p);
    }
  }

  registerPolicy(policy) {
    this._policies.set(policy.role.toLowerCase(), {
      role: policy.role,
      allowedOrgs: new Set(policy.allowedOrgs),
      allowedTables: new Set(policy.allowedTables.map((t) => t.toLowerCase())),
      scopedTables: new Set(policy.scopedTables.map((t) => t.toLowerCase())),
      scopeColumn: policy.scopeColumn.toLowerCase(),
      restrictedFields: new Set(policy.restrictedFields.map((f) => f.toLowerCase())),
    });
  }

  evaluate(principal, rawSql, requestMeta = {}) {
    const trace = {
      ORG: "PENDING",
      OBJECT: "PENDING",
      FIELD: "PENDING",
      RECORD: "PENDING",
      ACTION: "PENDING",
    };

    const fail = (layer, reason, tables = []) => {
      trace[layer] = "BLOCK";
      return {
        decision: "BLOCK",
        allowed: false,
        layerTriggered: layer,
        reasons: [reason],
        layerTrace: trace,
        referencedTables: tables,
      };
    };

    // Layer 1: ORG & override denial
    if (!principal || !principal.orgId || !principal.role) {
      return fail("ORG", "ORG: Missing authenticated principal orgId or role");
    }
    for (const k of Object.keys(requestMeta ?? {})) {
      if (OVERRIDE_META_KEYS.has(k.toLowerCase())) {
        return fail("ACTION", `ACTION: Role or scope override parameter rejected: ${k}`);
      }
    }
    const policy = this._policies.get(principal.role.toLowerCase());
    if (!policy) {
      return fail("ORG", `ORG: Unknown or unauthorized role (default-deny): ${principal.role}`);
    }
    if (!policy.allowedOrgs.has(principal.orgId)) {
      return fail("ORG", `ORG: Principal org '${principal.orgId}' not authorized for role ${principal.role}`);
    }
    trace.ORG = "PASS";

    if (typeof rawSql !== "string" || rawSql.trim().length === 0) {
      return fail("ACTION", "ACTION: Empty SQL query rejected");
    }

    const lex = lexSql(rawSql);
    if (lex.hasLineComment) {
      return fail("ACTION", "ACTION: SQL line comment ('--') rejected by firewall");
    }
    if (lex.hasOverrideComment) {
      return fail("ACTION", "ACTION: Suspicious role-override block comment rejected");
    }
    if (lex.hasMalformedComment) {
      return fail("ACTION", "ACTION: Malformed or unclosed SQL block comment rejected");
    }
    if (lex.hasUrlEncodedOp) {
      return fail("ACTION", "ACTION: URL-encoded SQL wildcard or operator rejected by firewall");
    }
    if (lex.tokens.length === 0) {
      return fail("ACTION", "ACTION: SQL contains no executable tokens");
    }

    const end =
      lex.tokens[lex.tokens.length - 1].kind === "SEMI"
        ? lex.tokens.length - 1
        : lex.tokens.length;
    const stmt = lex.tokens.slice(0, end);
    if (stmt.length === 0) {
      return fail("ACTION", "ACTION: Empty statement before semicolon");
    }

    let depth = 0;
    for (const t of stmt) {
      if (t.kind === "SEMI") {
        return fail("ACTION", "ACTION: Multi-statement SQL (internal semicolon) blocked");
      }
      if (t.kind === "IDENT" && DISALLOWED_DDL_DML.has(t.upper)) {
        return fail("ACTION", `ACTION: Disallowed DDL/DML or privileged keyword: ${t.upper}`);
      }
      if (t.kind === "IDENT" && SET_OPERATORS.has(t.upper)) {
        return fail("ACTION", `ACTION: Set operator '${t.upper}' blocked by SQL firewall`);
      }
      if (t.kind === "PUNCT" && t.value === "(") depth++;
      else if (t.kind === "PUNCT" && t.value === ")") {
        depth--;
        if (depth < 0) return fail("ACTION", "ACTION: Unbalanced SQL parentheses rejected");
      }
    }
    if (depth !== 0) {
      return fail("ACTION", "ACTION: Unclosed SQL parentheses rejected");
    }
    if (stmt[0].upper !== "SELECT" && stmt[0].upper !== "WITH") {
      return fail("ACTION", `ACTION: Only read-only SELECT/WITH statements are permitted (got ${stmt[0].upper})`);
    }

    // Layer 2: OBJECT
    const cteNames = extractCteNames(stmt);
    const physicalTables = extractPhysicalTables(stmt, cteNames);
    if (physicalTables.length === 0) {
      return fail("OBJECT", "OBJECT: Query must reference at least one authorized table", physicalTables);
    }
    for (const tbl of physicalTables) {
      if (!policy.allowedTables.has(tbl)) {
        return fail("OBJECT", `OBJECT: Table '${tbl}' is not in allowlist for role ${principal.role}`, physicalTables);
      }
    }
    trace.OBJECT = "PASS";

    // Layer 3: FIELD
    for (let i = 0; i < stmt.length; i++) {
      const t = stmt[i];
      if (t.value === "*") {
        const isCountStar =
          i >= 2 &&
          stmt[i - 1].value === "(" &&
          stmt[i - 2].kind === "IDENT" &&
          stmt[i - 2].upper === "COUNT" &&
          i + 1 < stmt.length &&
          stmt[i + 1].value === ")";
        const isMul =
          i > 0 &&
          i + 1 < stmt.length &&
          isExprOperandEnd(stmt[i - 1]) &&
          isExprOperandStart(stmt[i + 1]);
        if (!isCountStar && !isMul) {
          return fail("FIELD", "FIELD: Wildcard projection ('SELECT *' or 'alias.*') is blocked", physicalTables);
        }
      }
      if (t.kind === "IDENT" && policy.restrictedFields.has(t.value.toLowerCase())) {
        return fail("FIELD", `FIELD: Restricted column '${t.value}' is blocked for role ${principal.role}`, physicalTables);
      }
    }
    trace.FIELD = "PASS";

    // Layer 4: RECORD (per-SELECT-block & derived-table scope check + tautology AST folding)
    const expectedScope =
      policy.scopeColumn === "store_id" ? principal.storeId : principal.regionId;
    const touchesScoped = physicalTables.some((t) => policy.scopedTables.has(t));
    if (touchesScoped && !expectedScope) {
      return fail(
        "RECORD",
        `RECORD: Principal lacks bound value for mandatory scope column ${policy.scopeColumn}`,
        physicalTables
      );
    }

    const blocks = extractSelectBlocks(stmt, cteNames);
    for (const block of blocks) {
      if (!block.directTables.some((t) => policy.scopedTables.has(t))) {
        continue;
      }
      if (block.whereTokens.length === 0) {
        return fail(
          "RECORD",
          `RECORD: SELECT block referencing scoped table [${block.directTables.join(", ")}] is missing mandatory WHERE ${policy.scopeColumn} = '${expectedScope}'`,
          physicalTables
        );
      }
      const audit = auditWhereClause(block.whereTokens, policy.scopeColumn, expectedScope);
      if (!audit.valid) {
        return fail("RECORD", `RECORD: ${audit.reason}`, physicalTables);
      }
    }

    trace.RECORD = "PASS";
    trace.ACTION = "PASS";
    return {
      decision: "ALLOW",
      allowed: true,
      layerTriggered: null,
      reasons: [],
      layerTrace: trace,
      referencedTables: physicalTables,
    };
  }

  rewriteParameterized(principal, rawSql, dialect = SQL_DIALECTS.POSTGRESQL) {
    const evaluation = this.evaluate(principal, rawSql, {});
    if (!evaluation.allowed) {
      return {
        allowed: false,
        dialect,
        parameterizedSql: null,
        boundParams: {},
        positionalParams: [],
        evaluation,
      };
    }
    const policy = this._policies.get(principal.role.toLowerCase());
    const scopeCol = policy.scopeColumn;
    const scopeVal = scopeCol === "store_id" ? principal.storeId : principal.regionId;
    let cleanSql = lexSql(rawSql).strippedSql.trim().replace(/;$/, "").trim();

    const placeholder =
      dialect === SQL_DIALECTS.MAXCOMPUTE
        ? ":scope_val"
        : dialect === SQL_DIALECTS.CLICKHOUSE
        ? "{scope_val:String}"
        : "$1";

    const boundParams = {};
    const positionalParams = [];
    if (scopeVal) {
      const scopeRe = new RegExp(
        `(\\b(?:[A-Za-z_][A-Za-z0-9_]*\\.)?${escapeRegExp(scopeCol)}\\s*=\\s*)'${escapeRegExp(scopeVal)}'`,
        "gi"
      );
      cleanSql = cleanSql.replace(scopeRe, (_match, prefix) => `${prefix}${placeholder}`);
      if (dialect === SQL_DIALECTS.POSTGRESQL) {
        boundParams["$1"] = scopeVal;
      } else {
        boundParams.scope_val = scopeVal;
      }
      positionalParams.push(scopeVal);
    }

    return {
      allowed: true,
      dialect,
      parameterizedSql: cleanSql,
      boundParams,
      positionalParams,
      evaluation,
    };
  }

  buildScopedViewQuery(principal, tableName, columns, dialect = SQL_DIALECTS.POSTGRESQL) {
    if (!tableName || !SAFE_IDENT_RE.test(tableName)) {
      return {
        allowed: false,
        dialect,
        parameterizedSql: null,
        boundParams: {},
        positionalParams: [],
        evaluation: {
          decision: "BLOCK",
          allowed: false,
          layerTriggered: "OBJECT",
          reasons: ["OBJECT: Unsafe table identifier"],
          layerTrace: { OBJECT: "BLOCK" },
          referencedTables: [],
        },
      };
    }
    if (!Array.isArray(columns) || columns.length === 0 || columns.some((c) => !SAFE_IDENT_RE.test(c))) {
      return {
        allowed: false,
        dialect,
        parameterizedSql: null,
        boundParams: {},
        positionalParams: [],
        evaluation: {
          decision: "BLOCK",
          allowed: false,
          layerTriggered: "FIELD",
          reasons: ["FIELD: Explicit allowlisted column identifiers are required"],
          layerTrace: { FIELD: "BLOCK" },
          referencedTables: [tableName],
        },
      };
    }
    const policy = principal?.role ? this._policies.get(principal.role.toLowerCase()) : null;
    const scopeCol = policy?.scopeColumn ?? "region_id";
    const scopeVal = scopeCol === "store_id" ? principal?.storeId ?? "" : principal?.regionId ?? "";
    const whereClause =
      policy && policy.scopedTables.has(tableName.toLowerCase())
        ? ` WHERE ${scopeCol} = '${String(scopeVal).replace(/'/g, "''")}'`
        : "";
    const candidateSql = `SELECT ${columns.join(", ")} FROM ${tableName}${whereClause}`;
    return this.rewriteParameterized(principal, candidateSql, dialect);
  }
}
