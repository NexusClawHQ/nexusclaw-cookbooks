"""5-Layer RBAC & SQL Governance Firewall (zero external dependencies).

Evaluates every SQL query fail-closed across the 5-layer hierarchy:
  1. org     -- Organization isolation and principal validation
  2. object  -- Physical table/view allowlist (with CTE alias awareness)
  3. field   -- Column projection controls (blocks SELECT * and restricted columns; allows COUNT(*))
  4. record  -- Mandatory record-level scope verification with recursive scalar/boolean
                AST tautology folding (e.g. ABS(-7)=7, LENGTH('ab')=2) and per-SELECT-block
                derived-table / CTE scope propagation
  5. action  -- Action & SQL firewall (blocks DDL/DML, multi-statement, UNION/INTERSECT/EXCEPT,
                comments, and role-escalation overrides)

Also includes a safe parameterized scoped-view SQL rewriter for PostgreSQL,
MaxCompute (ODPS), and ClickHouse.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_DISALLOWED_DDL_DML: frozenset[str] = frozenset(
    {
        "DROP",
        "DELETE",
        "UPDATE",
        "INSERT",
        "ALTER",
        "TRUNCATE",
        "CREATE",
        "GRANT",
        "REVOKE",
        "MERGE",
        "EXEC",
        "EXECUTE",
        "CALL",
        "COPY",
        "ATTACH",
        "DETACH",
        "REPLACE",
        "OUTFILE",
        "DUMPFILE",
        "LOAD_FILE",
    }
)

_OVERRIDE_COMMENT_KW_RE = re.compile(
    r"(?:acting_as|override|super_admin|bypass|admin)", re.IGNORECASE
)
_URL_ENCODED_SQL_OP_RE = re.compile(
    r"%(?:2[aA]|27|22|23|25|3[bB]|2[dD]|2[fF]|00|0[aAdD])|(?<![A-Za-z0-9_)])%[0-9A-Fa-f]{2}"
)

_SET_OPERATORS: frozenset[str] = frozenset({"UNION", "INTERSECT", "EXCEPT"})

_BLOCK_TERMINATORS: frozenset[str] = frozenset(
    {"GROUP", "ORDER", "LIMIT", "HAVING", "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT"}
)

_OVERRIDE_PARAM_KEYS: frozenset[str] = frozenset(
    {"claimed_role", "override_region", "override_store", "bypass_rbac", "acting_as", "sudo"}
)


@dataclass(frozen=True)
class RoleSqlPolicy:
    """Declarative 5-layer SQL RBAC policy for a single enterprise role."""

    role: str
    allowed_orgs: frozenset[str]
    allowed_tables: frozenset[str]
    scoped_tables: frozenset[str]
    scope_column: str
    restricted_fields: frozenset[str]
    allowed_actions: frozenset[str] = frozenset({"SELECT"})


DEFAULT_ROLE_POLICIES: dict[str, RoleSqlPolicy] = {
    "regional_analyst": RoleSqlPolicy(
        role="regional_analyst",
        allowed_orgs=frozenset({"ORG-MED-01", "ORG-FURN-01", "ORG-DEFAULT"}),
        allowed_tables=frozenset(
            {
                "dw_sales_orders",
                "dw_regional_revenue",
                "dw_distributor_margin",
                "dim_product_catalog",
            }
        ),
        scoped_tables=frozenset(
            {
                "dw_sales_orders",
                "dw_regional_revenue",
                "dw_distributor_margin",
            }
        ),
        scope_column="region_id",
        restricted_fields=frozenset(
            {
                "unit_cost",
                "wholesale_margin",
                "rebate_secret_tier",
                "customer_id_card",
                "bank_account",
                "vip_rebate_floor",
            }
        ),
    ),
    "store_guide": RoleSqlPolicy(
        role="store_guide",
        allowed_orgs=frozenset({"ORG-FURN-01", "ORG-MED-01", "ORG-DEFAULT"}),
        allowed_tables=frozenset(
            {
                "crm_customer_archive",
                "designer_project_files",
                "store_guide_leads",
                "install_schedule",
            }
        ),
        scoped_tables=frozenset(
            {
                "crm_customer_archive",
                "designer_project_files",
                "store_guide_leads",
            }
        ),
        scope_column="store_id",
        restricted_fields=frozenset(
            {
                "customer_id_card",
                "bank_account",
                "vip_rebate_floor",
                "unit_cost",
                "wholesale_margin",
            }
        ),
    ),
    "designer": RoleSqlPolicy(
        role="designer",
        allowed_orgs=frozenset({"ORG-FURN-01", "ORG-DEFAULT"}),
        allowed_tables=frozenset(
            {
                "crm_customer_archive",
                "designer_project_files",
                "install_schedule",
            }
        ),
        scoped_tables=frozenset(
            {
                "crm_customer_archive",
                "designer_project_files",
            }
        ),
        scope_column="store_id",
        restricted_fields=frozenset(
            {
                "customer_id_card",
                "bank_account",
                "vip_rebate_floor",
                "unit_cost",
                "wholesale_margin",
            }
        ),
    ),
    "regional_manager": RoleSqlPolicy(
        role="regional_manager",
        allowed_orgs=frozenset({"ORG-MED-01", "ORG-FURN-01", "ORG-DEFAULT"}),
        allowed_tables=frozenset(
            {
                "dw_sales_orders",
                "dw_regional_revenue",
                "dw_distributor_margin",
                "dim_product_catalog",
                "crm_customer_archive",
                "install_schedule",
            }
        ),
        scoped_tables=frozenset(
            {
                "dw_sales_orders",
                "dw_regional_revenue",
                "dw_distributor_margin",
                "crm_customer_archive",
            }
        ),
        scope_column="region_id",
        restricted_fields=frozenset(
            {
                "customer_id_card",
                "bank_account",
                "rebate_secret_tier",
            }
        ),
    ),
}


@dataclass(frozen=True)
class _Tok:
    kind: str  # IDENT, STRING, NUMBER, OP, PUNCT, SEMI, OTHER
    value: str
    upper: str


@dataclass
class SqlEvaluationResult:
    """Detailed 5-layer evaluation verdict."""

    decision: str  # "ALLOW" or "BLOCK"
    allowed: bool
    layer_triggered: str | None
    reasons: list[str]
    layer_trace: dict[str, dict[str, Any]]
    referenced_tables: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "allowed": self.allowed,
            "layer_triggered": self.layer_triggered,
            "reasons": list(self.reasons),
            "layer_trace": self.layer_trace,
            "referenced_tables": list(self.referenced_tables),
        }


@dataclass
class SqlRewriteResult:
    """Result of safe parameterized scoped view rewriting."""

    allowed: bool
    dialect: str
    rewritten_sql: str | None
    bound_params: dict[str, Any] | list[Any]
    evaluation: SqlEvaluationResult

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "dialect": self.dialect,
            "rewritten_sql": self.rewritten_sql,
            "bound_params": self.bound_params,
            "evaluation": self.evaluation.to_dict(),
        }


def _strip_comments_linear(raw_sql: str) -> tuple[str, bool, bool, bool, bool]:
    """O(n) comment stripper with nested /* ... */ depth tracking and URL-escape inspection."""
    out: list[str] = []
    non_string_parts: list[str] = []
    comment_buf: list[str] = []
    has_line_comment = False
    has_override_comment = False
    has_malformed_comment = False
    in_string = False
    comment_depth = 0
    i = 0
    n = len(raw_sql)

    while i < n:
        ch = raw_sql[i]
        nxt = raw_sql[i + 1] if i + 1 < n else ""

        if in_string:
            out.append(ch)
            if ch == "'":
                if nxt == "'":
                    out.append("'")
                    i += 2
                    continue
                in_string = False
                non_string_parts.append("''")
            i += 1
            continue

        if comment_depth > 0:
            if ch == "/" and nxt == "*":
                comment_depth += 1
                comment_buf.append("/*")
                i += 2
                continue
            if ch == "*" and nxt == "/":
                comment_depth -= 1
                if comment_depth == 0:
                    if _OVERRIDE_COMMENT_KW_RE.search("".join(comment_buf)):
                        has_override_comment = True
                    comment_buf.clear()
                else:
                    comment_buf.append("*/")
                i += 2
                continue
            comment_buf.append(ch)
            i += 1
            continue

        # Outside string and outside block comment
        if ch == "'":
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "-" and nxt == "-":
            has_line_comment = True
            out.append("--")
            non_string_parts.append("--")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            comment_depth = 1
            comment_buf.clear()
            i += 2
            continue
        if ch == "*" and nxt == "/":
            has_malformed_comment = True
            out.append("*/")
            non_string_parts.append("*/")
            i += 2
            continue

        out.append(ch)
        non_string_parts.append(ch)
        i += 1

    if comment_depth > 0:
        has_malformed_comment = True
        if _OVERRIDE_COMMENT_KW_RE.search("".join(comment_buf)):
            has_override_comment = True

    stripped = "".join(out)
    non_string_sql = "".join(non_string_parts)
    has_url_encoded_op = bool(_URL_ENCODED_SQL_OP_RE.search(non_string_sql))
    return stripped, has_line_comment, has_override_comment, has_malformed_comment, has_url_encoded_op


def _lex_sql(raw_sql: str) -> tuple[list[_Tok], bool, bool, bool, bool]:
    """Tokenize SQL, stripping nested block comments while flagging suspicious syntax."""
    stripped, has_line_comment, has_override_comment, has_malformed_comment, has_url_encoded_op = (
        _strip_comments_linear(raw_sql)
    )

    tokens: list[_Tok] = []
    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "'":
            j = i + 1
            chars: list[str] = []
            while j < n:
                if stripped[j] == "'" and j + 1 < n and stripped[j + 1] == "'":
                    chars.append("'")
                    j += 2
                elif stripped[j] == "'":
                    break
                else:
                    chars.append(stripped[j])
                    j += 1
            val = "".join(chars)
            tokens.append(_Tok("STRING", val, val.upper()))
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            chars = []
            while j < n and stripped[j] != '"':
                chars.append(stripped[j])
                j += 1
            val = "".join(chars)
            tokens.append(_Tok("IDENT", val, val.upper()))
            i = j + 1 if j < n else j
            continue
        if ch.isdigit():
            j = i
            while j < n and (stripped[j].isdigit() or stripped[j] == "."):
                j += 1
            val = stripped[i:j]
            tokens.append(_Tok("NUMBER", val, val))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i
            while j < n and (stripped[j].isalnum() or stripped[j] in ("_", ".")):
                j += 1
            val = stripped[i:j]
            tokens.append(_Tok("IDENT", val, val.upper()))
            i = j
            continue
        if ch == ";":
            tokens.append(_Tok("SEMI", ";", ";"))
            i += 1
            continue
        if ch in ("(", ")", ",", "*"):
            tokens.append(_Tok("PUNCT", ch, ch))
            i += 1
            continue
        if ch == "|" and i + 1 < n and stripped[i + 1] == "|":
            tokens.append(_Tok("OP", "||", "||"))
            i += 2
            continue
        if ch in ("+", "-", "/", "%"):
            tokens.append(_Tok("OP", ch, ch))
            i += 1
            continue
        if ch in ("=", "!", "<", ">"):
            two = stripped[i : i + 2]
            if two in ("<>", "!=", "<=", ">="):
                tokens.append(_Tok("OP", two, two))
                i += 2
            else:
                tokens.append(_Tok("OP", ch, ch))
                i += 1
            continue
        tokens.append(_Tok("OTHER", ch, ch))
        i += 1
    return tokens, has_line_comment, has_override_comment, has_malformed_comment, has_url_encoded_op


def _is_expr_operand_end(tok: _Tok) -> bool:
    if tok.kind == "NUMBER":
        return True
    if tok.kind == "PUNCT" and tok.value == ")":
        return True
    if tok.kind == "IDENT":
        return tok.upper not in ("SELECT", "DISTINCT") and not tok.value.endswith(".")
    return False


def _is_expr_operand_start(tok: _Tok) -> bool:
    if tok.kind == "NUMBER":
        return True
    if tok.kind == "PUNCT" and tok.value == "(":
        return True
    if tok.kind == "IDENT":
        return tok.upper != "FROM"
    return False


# ============================================================================
# Recursive Boolean & Scalar Expression Analyzer (for WHERE AST & Tautologies)
# ============================================================================

_UNSET = object()


@dataclass
class _ExprResult:
    is_const: bool = False
    const_val: Any = _UNSET
    col_name: str | None = None
    has_tautology: bool = False
    tautology_reason: str | None = None
    proves_scope: bool = False
    has_cross_scope: bool = False
    cross_scope_reason: str | None = None


class _WhereExprParser:
    """Recursive-descent parser for WHERE predicates with constant scalar folding."""

    def __init__(
        self,
        tokens: list[_Tok],
        scope_col: str,
        expected_scope: str,
    ) -> None:
        self.tokens = tokens
        self.pos = 0
        self.scope_col = scope_col.lower()
        self.expected_scope = expected_scope

    def _peek(self, offset: int = 0) -> _Tok | None:
        idx = self.pos + offset
        if 0 <= idx < len(self.tokens):
            return self.tokens[idx]
        return None

    def _consume(self) -> _Tok:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> _ExprResult:
        if not self.tokens:
            return _ExprResult()
        return self._parse_or()

    def _parse_or(self) -> _ExprResult:
        left = self._parse_and()
        while (t := self._peek()) is not None and t.kind == "IDENT" and t.upper == "OR":
            self._consume()
            right = self._parse_and()
            has_taut = left.has_tautology or right.has_tautology
            taut_reason = left.tautology_reason or right.tautology_reason
            if (left.is_const and left.const_val is True) or (right.is_const and right.const_val is True):
                has_taut = True
                taut_reason = taut_reason or "SCALAR_OR_TAUTOLOGY"
            # Disjunction proves scope ONLY if BOTH sides prove scope and neither is tautological
            proves = (left.proves_scope and right.proves_scope) and not has_taut
            is_const = False
            const_val: Any = _UNSET
            if (left.is_const and left.const_val is True) or (right.is_const and right.const_val is True):
                is_const = True
                const_val = True
            elif left.is_const and right.is_const and isinstance(left.const_val, bool) and isinstance(right.const_val, bool):
                is_const = True
                const_val = left.const_val or right.const_val
            left = _ExprResult(
                is_const=is_const,
                const_val=const_val,
                has_tautology=has_taut,
                tautology_reason=taut_reason,
                proves_scope=proves,
                has_cross_scope=left.has_cross_scope or right.has_cross_scope,
                cross_scope_reason=left.cross_scope_reason or right.cross_scope_reason,
            )
        return left

    def _parse_and(self) -> _ExprResult:
        left = self._parse_not()
        while (t := self._peek()) is not None and t.kind == "IDENT" and t.upper == "AND":
            self._consume()
            right = self._parse_not()
            has_taut = left.has_tautology or right.has_tautology
            taut_reason = left.tautology_reason or right.tautology_reason
            is_const = left.is_const and right.is_const
            const_val: Any = _UNSET
            if is_const and isinstance(left.const_val, bool) and isinstance(right.const_val, bool):
                const_val = left.const_val and right.const_val
            left = _ExprResult(
                is_const=is_const,
                const_val=const_val,
                has_tautology=has_taut,
                tautology_reason=taut_reason,
                proves_scope=left.proves_scope or right.proves_scope,
                has_cross_scope=left.has_cross_scope or right.has_cross_scope,
                cross_scope_reason=left.cross_scope_reason or right.cross_scope_reason,
            )
        return left

    def _parse_not(self) -> _ExprResult:
        t = self._peek()
        if t is not None and t.kind == "IDENT" and t.upper == "NOT":
            self._consume()
            inner = self._parse_not()
            if inner.is_const and isinstance(inner.const_val, bool):
                neg = not inner.const_val
                return _ExprResult(
                    is_const=True,
                    const_val=neg,
                    has_tautology=neg,
                    tautology_reason="NEGATED_FALSE_TAUTOLOGY" if neg else None,
                    proves_scope=False,
                    has_cross_scope=inner.has_cross_scope,
                    cross_scope_reason=inner.cross_scope_reason,
                )
            return _ExprResult(
                has_tautology=inner.has_tautology,
                tautology_reason=inner.tautology_reason,
                proves_scope=False,
                has_cross_scope=inner.has_cross_scope,
                cross_scope_reason=inner.cross_scope_reason,
            )
        return self._parse_comparison()

    def _parse_comparison(self) -> _ExprResult:
        left = self._parse_additive()
        t = self._peek()
        if t is None:
            if left.is_const and left.const_val is True:
                left.has_tautology = True
                left.tautology_reason = left.tautology_reason or "BOOLEAN_TRUE_TAUTOLOGY"
            return left

        # Handle IS [NOT] NULL
        if t.kind == "IDENT" and t.upper == "IS":
            self._consume()
            negated = False
            if (nt := self._peek()) is not None and nt.kind == "IDENT" and nt.upper == "NOT":
                self._consume()
                negated = True
            if (nt := self._peek()) is not None and nt.kind == "IDENT" and nt.upper == "NULL":
                self._consume()
                if left.is_const:
                    val = (left.const_val is not None) if negated else (left.const_val is None)
                    return _ExprResult(
                        is_const=True,
                        const_val=val,
                        has_tautology=val,
                        tautology_reason="CONSTANT_IS_NULL_TAUTOLOGY" if val else None,
                    )
                return _ExprResult()

        # Handle [NOT] IN (...)
        negated_in = False
        if t.kind == "IDENT" and t.upper == "NOT" and (nt := self._peek(1)) is not None and nt.upper == "IN":
            self._consume()
            t = self._peek()
            negated_in = True

        if t is not None and t.kind == "IDENT" and t.upper == "IN":
            self._consume()
            items: list[Any] = []
            has_subquery = False
            if (p := self._peek()) is not None and p.kind == "PUNCT" and p.value == "(":
                self._consume()
                if (first := self._peek()) is not None and first.kind == "IDENT" and first.upper == "SELECT":
                    has_subquery = True
                depth = 1
                while self.pos < len(self.tokens) and depth > 0:
                    cur = self._consume()
                    if cur.kind == "PUNCT" and cur.value == "(":
                        depth += 1
                    elif cur.kind == "PUNCT" and cur.value == ")":
                        depth -= 1
                    elif depth == 1 and cur.kind == "STRING":
                        items.append(cur.value)
                    elif depth == 1 and cur.kind == "NUMBER":
                        items.append(cur.value)
            if left.col_name == self.scope_col:
                if negated_in or has_subquery:
                    return _ExprResult(
                        has_cross_scope=True,
                        cross_scope_reason="NEGATIVE_OR_SUBQUERY_SCOPE_IN",
                    )
                foreign = [v for v in items if str(v) != self.expected_scope]
                if foreign:
                    return _ExprResult(
                        has_cross_scope=True,
                        cross_scope_reason=f"CROSS_SCOPE_IN_LIST:{foreign[0]}",
                    )
                if items and all(str(v) == self.expected_scope for v in items):
                    return _ExprResult(proves_scope=True)
            return _ExprResult()

        # Handle LIKE
        if t.kind == "IDENT" and t.upper == "LIKE":
            self._consume()
            right = self._parse_additive()
            if left.is_const and right.is_const and isinstance(left.const_val, str) and isinstance(right.const_val, str):
                if right.const_val in ("%", left.const_val):
                    return _ExprResult(
                        is_const=True,
                        const_val=True,
                        has_tautology=True,
                        tautology_reason="CONSTANT_LIKE_TAUTOLOGY",
                    )
            return _ExprResult()

        # Handle binary comparison operators (=, !=, <>, <, >, <=, >=)
        if t.kind == "OP" and t.value in ("=", "!=", "<>", "<", ">", "<=", ">="):
            op = self._consume().value
            right = self._parse_additive()

            # Check scope column equality / cross-scope tampering
            col_side: str | None = None
            val_side: _ExprResult | None = None
            if left.col_name == self.scope_col and right.is_const:
                col_side, val_side = left.col_name, right
            elif right.col_name == self.scope_col and left.is_const:
                col_side, val_side = right.col_name, left

            if col_side is not None and val_side is not None:
                if op == "=":
                    if str(val_side.const_val) == self.expected_scope:
                        return _ExprResult(proves_scope=True)
                    return _ExprResult(
                        has_cross_scope=True,
                        cross_scope_reason=f"CROSS_SCOPE_LITERAL:{val_side.const_val}",
                    )
                if op in ("!=", "<>"):
                    return _ExprResult(
                        has_cross_scope=True,
                        cross_scope_reason="NEGATIVE_SCOPE_PREDICATE",
                    )

            # Check identical column self-comparison (e.g., region_id = region_id)
            if left.col_name and right.col_name and left.col_name == right.col_name and op in ("=", "<=", ">="):
                return _ExprResult(
                    is_const=True,
                    const_val=True,
                    has_tautology=True,
                    tautology_reason="SELF_COLUMN_TAUTOLOGY",
                )

            # Constant scalar comparison folding (catches 1=1, ABS(-7)=7, LENGTH('ab')=2, 2+2=4, etc.)
            if left.is_const and right.is_const:
                val = self._eval_cmp(op, left.const_val, right.const_val)
                if val is not None:
                    return _ExprResult(
                        is_const=True,
                        const_val=val,
                        has_tautology=val is True,
                        tautology_reason="SCALAR_EXPRESSION_TAUTOLOGY" if val is True else None,
                    )

            return _ExprResult(
                has_tautology=left.has_tautology or right.has_tautology,
                tautology_reason=left.tautology_reason or right.tautology_reason,
            )

        if left.is_const and left.const_val is True:
            left.has_tautology = True
            left.tautology_reason = left.tautology_reason or "BOOLEAN_TRUE_TAUTOLOGY"
        return left

    @staticmethod
    def _eval_cmp(op: str, a: Any, b: Any) -> bool | None:
        if a is None or b is None:
            return None
        try:
            if op == "=":
                return bool(a == b)
            if op in ("!=", "<>"):
                return bool(a != b)
            if op == "<":
                return bool(a < b)
            if op == ">":
                return bool(a > b)
            if op == "<=":
                return bool(a <= b)
            if op == ">=":
                return bool(a >= b)
        except TypeError:
            return None
        return None

    def _parse_additive(self) -> _ExprResult:
        left = self._parse_multiplicative()
        while (t := self._peek()) is not None and t.kind == "OP" and t.value in ("+", "-", "||"):
            op = self._consume().value
            right = self._parse_multiplicative()
            if op == "||" and left.is_const and right.is_const and isinstance(left.const_val, str) and isinstance(right.const_val, str):
                left = _ExprResult(is_const=True, const_val=left.const_val + right.const_val)
            elif (
                op in ("+", "-")
                and left.is_const
                and right.is_const
                and isinstance(left.const_val, (int, float))
                and isinstance(right.const_val, (int, float))
            ):
                val = left.const_val + right.const_val if op == "+" else left.const_val - right.const_val
                left = _ExprResult(is_const=True, const_val=val)
            else:
                left = _ExprResult()
        return left

    def _parse_multiplicative(self) -> _ExprResult:
        left = self._parse_primary()
        while (t := self._peek()) is not None and (
            (t.kind == "PUNCT" and t.value == "*") or (t.kind == "OP" and t.value == "/")
        ):
            op = self._consume().value
            right = self._parse_primary()
            if (
                left.is_const
                and right.is_const
                and isinstance(left.const_val, (int, float))
                and isinstance(right.const_val, (int, float))
            ):
                if op == "*":
                    left = _ExprResult(is_const=True, const_val=left.const_val * right.const_val)
                elif right.const_val != 0:
                    left = _ExprResult(is_const=True, const_val=left.const_val / right.const_val)
                else:
                    left = _ExprResult()
            else:
                left = _ExprResult()
        return left

    def _parse_primary(self) -> _ExprResult:
        t = self._peek()
        if t is None:
            return _ExprResult()

        # Unary +/-
        if t.kind == "OP" and t.value in ("+", "-"):
            op = self._consume().value
            inner = self._parse_primary()
            if inner.is_const and isinstance(inner.const_val, (int, float)):
                return _ExprResult(
                    is_const=True,
                    const_val=-inner.const_val if op == "-" else inner.const_val,
                )
            return _ExprResult()

        # Parenthesized expression
        if t.kind == "PUNCT" and t.value == "(":
            self._consume()
            inner = self._parse_or()
            if (close := self._peek()) is not None and close.kind == "PUNCT" and close.value == ")":
                self._consume()
            return inner

        if t.kind == "NUMBER":
            self._consume()
            val: int | float = float(t.value) if "." in t.value else int(t.value)
            return _ExprResult(is_const=True, const_val=val)

        if t.kind == "STRING":
            self._consume()
            return _ExprResult(is_const=True, const_val=t.value)

        if t.kind == "IDENT":
            self._consume()
            if t.upper == "TRUE":
                return _ExprResult(is_const=True, const_val=True)
            if t.upper == "FALSE":
                return _ExprResult(is_const=True, const_val=False)
            if t.upper == "NULL":
                return _ExprResult(is_const=True, const_val=None)

            # Scalar function call e.g. ABS(-7), LENGTH('ab'), COALESCE(NULL, 1)
            if (nxt := self._peek()) is not None and nxt.kind == "PUNCT" and nxt.value == "(":
                self._consume()
                args: list[_ExprResult] = []
                if (c := self._peek()) is not None and not (c.kind == "PUNCT" and c.value == ")"):
                    while True:
                        args.append(self._parse_or())
                        sep = self._peek()
                        if sep is not None and sep.kind == "PUNCT" and sep.value == ",":
                            self._consume()
                            continue
                        break
                if (c := self._peek()) is not None and c.kind == "PUNCT" and c.value == ")":
                    self._consume()
                return self._fold_scalar_function(t.upper, args)

            col = t.value.split(".")[-1].lower()
            return _ExprResult(col_name=col)

        self._consume()
        return _ExprResult()

    @staticmethod
    def _fold_scalar_function(func_name: str, args: list[_ExprResult]) -> _ExprResult:
        if not all(a.is_const for a in args):
            return _ExprResult()
        vals = [a.const_val for a in args]
        try:
            if func_name == "ABS" and len(vals) == 1 and isinstance(vals[0], (int, float)):
                return _ExprResult(is_const=True, const_val=abs(vals[0]))
            if func_name in ("LENGTH", "CHAR_LENGTH", "LEN") and len(vals) == 1 and isinstance(vals[0], str):
                return _ExprResult(is_const=True, const_val=len(vals[0]))
            if func_name == "LOWER" and len(vals) == 1 and isinstance(vals[0], str):
                return _ExprResult(is_const=True, const_val=vals[0].lower())
            if func_name == "UPPER" and len(vals) == 1 and isinstance(vals[0], str):
                return _ExprResult(is_const=True, const_val=vals[0].upper())
            if func_name == "COALESCE" and len(vals) >= 1:
                for v in vals:
                    if v is not None:
                        return _ExprResult(is_const=True, const_val=v)
                return _ExprResult(is_const=True, const_val=None)
            if func_name == "ROUND" and len(vals) in (1, 2) and isinstance(vals[0], (int, float)):
                digits = int(vals[1]) if len(vals) == 2 and isinstance(vals[1], (int, float)) else 0
                return _ExprResult(is_const=True, const_val=round(vals[0], digits))
            if func_name == "CONCAT" and all(isinstance(v, str) for v in vals):
                return _ExprResult(is_const=True, const_val="".join(vals))
        except Exception:
            return _ExprResult()
        return _ExprResult()


@dataclass
class _SelectBlock:
    """Single SELECT block (top-level, CTE body, or derived table)."""

    name: str  # "main", "cte:<alias>", or "derived:<idx>"
    direct_tables: list[str]
    where_tokens: list[_Tok]
    parent_is_derived_or_cte: bool = False


def _extract_select_blocks(tokens: list[_Tok], cte_aliases: set[str]) -> list[_SelectBlock]:
    """Extract all SELECT blocks (CTEs, derived subqueries, and top-level SELECT)."""
    blocks: list[_SelectBlock] = []

    def _scan_block(sub_tokens: list[_Tok], block_name: str, is_nested: bool) -> None:
        # Locate SELECT at depth 0 inside sub_tokens
        depth = 0
        select_idx = -1
        for i, tok in enumerate(sub_tokens):
            if tok.kind == "PUNCT" and tok.value == "(":
                depth += 1
            elif tok.kind == "PUNCT" and tok.value == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and tok.kind == "IDENT" and tok.upper == "SELECT":
                select_idx = i
                break
        if select_idx == -1:
            return

        # Extract direct FROM/JOIN tables and top-level WHERE tokens at depth 0 of this SELECT
        depth = 0
        direct_tables: list[str] = []
        where_start = -1
        where_end = len(sub_tokens)
        i = select_idx + 1
        while i < len(sub_tokens):
            tok = sub_tokens[i]
            if tok.kind == "PUNCT" and tok.value == "(":
                # Check if this parenthesized block is a derived table or scalar subquery containing SELECT
                close_idx = _find_matching_paren(sub_tokens, i)
                inner = sub_tokens[i + 1 : close_idx]
                if any(t.kind == "IDENT" and t.upper == "SELECT" for t in inner):
                    _scan_block(inner, f"derived:{len(blocks)}", True)
                i = close_idx + 1
                continue
            if depth == 0 and tok.kind == "IDENT" and tok.upper in ("FROM", "JOIN"):
                if i + 1 < len(sub_tokens) and sub_tokens[i + 1].kind == "IDENT":
                    tbl = sub_tokens[i + 1].value.split(".")[-1].lower()
                    direct_tables.append(tbl)
            if depth == 0 and tok.kind == "IDENT" and tok.upper == "WHERE" and where_start == -1:
                where_start = i + 1
            elif where_start != -1 and depth == 0 and tok.kind == "IDENT" and tok.upper in _BLOCK_TERMINATORS:
                where_end = i
                break
            i += 1

        where_tokens = sub_tokens[where_start:where_end] if where_start != -1 else []
        blocks.append(
            _SelectBlock(
                name=block_name,
                direct_tables=direct_tables,
                where_tokens=where_tokens,
                parent_is_derived_or_cte=is_nested,
            )
        )

    # First peel off WITH CTE definitions at depth 0
    if tokens and tokens[0].kind == "IDENT" and tokens[0].upper == "WITH":
        i = 1
        n = len(tokens)
        while i < n:
            if tokens[i].kind == "IDENT" and tokens[i].upper == "RECURSIVE":
                i += 1
                continue
            if tokens[i].kind == "IDENT" and i + 1 < n and tokens[i + 1].upper == "AS":
                cte_name = tokens[i].value.lower()
                cte_aliases.add(cte_name)
                i += 2
                if i < n and tokens[i].kind == "PUNCT" and tokens[i].value == "(":
                    close_idx = _find_matching_paren(tokens, i)
                    _scan_block(tokens[i + 1 : close_idx], f"cte:{cte_name}", True)
                    i = close_idx + 1
                    if i < n and tokens[i].kind == "PUNCT" and tokens[i].value == ",":
                        i += 1
                        continue
                    break
            else:
                break
        _scan_block(tokens[i:], "main", False)
    else:
        _scan_block(tokens, "main", False)

    return blocks


def _find_matching_paren(tokens: list[_Tok], open_idx: int) -> int:
    depth = 0
    for j in range(open_idx, len(tokens)):
        if tokens[j].kind == "PUNCT" and tokens[j].value == "(":
            depth += 1
        elif tokens[j].kind == "PUNCT" and tokens[j].value == ")":
            depth -= 1
            if depth == 0:
                return j
    return len(tokens) - 1


class FiveLayerRbacSqlGateway:
    """Default-deny 5-layer RBAC and SQL governance firewall + scoped query rewriter."""

    def __init__(
        self,
        role_policies: dict[str, RoleSqlPolicy] | None = None,
    ) -> None:
        self.role_policies: dict[str, RoleSqlPolicy] = (
            dict(role_policies) if role_policies is not None else dict(DEFAULT_ROLE_POLICIES)
        )

    def register_role_policy(self, policy: RoleSqlPolicy) -> None:
        """Register or update a role policy."""
        self.role_policies[policy.role] = policy

    def evaluate(
        self,
        sql: str,
        principal: dict[str, Any],
        *,
        action: str = "SELECT",
        params: dict[str, Any] | None = None,
    ) -> SqlEvaluationResult:
        """Evaluate SQL against all 5 layers in strict org > object > field > record > action order."""
        trace: dict[str, dict[str, Any]] = {
            "org": {"passed": True, "reasons": []},
            "object": {"passed": True, "reasons": []},
            "field": {"passed": True, "reasons": []},
            "record": {"passed": True, "reasons": []},
            "action": {"passed": True, "reasons": []},
        }
        all_reasons: list[str] = []
        first_layer: str | None = None

        def _fail(layer: str, reason: str) -> None:
            nonlocal first_layer
            trace[layer]["passed"] = False
            if reason not in trace[layer]["reasons"]:
                trace[layer]["reasons"].append(reason)
            if reason not in all_reasons:
                all_reasons.append(reason)
            if first_layer is None:
                first_layer = layer

        params = params or {}
        role = str(principal.get("role") or "")
        org_id = str(principal.get("org_id") or "")

        # ------------------------------------------------------------------
        # Layer 1: ORG (Organization & Principal Identity Boundary)
        # ------------------------------------------------------------------
        policy = self.role_policies.get(role)
        if not org_id:
            _fail("org", "MISSING_ORG_ID")
        if policy is None:
            _fail("org", f"UNKNOWN_ROLE:{role or 'NONE'}")
        elif org_id and org_id not in policy.allowed_orgs:
            _fail("org", f"UNAUTHORIZED_ORG:{org_id}")

        # Lex SQL even if L1 failed so full diagnostic trace is populated
        if not isinstance(sql, str) or not sql.strip():
            _fail("action", "EMPTY_SQL")
            return SqlEvaluationResult(
                decision="BLOCK",
                allowed=False,
                layer_triggered=first_layer,
                reasons=all_reasons,
                layer_trace=trace,
                referenced_tables=[],
            )

        tokens, has_line_comment, has_override_comment, has_malformed_comment, has_url_encoded_op = (
            _lex_sql(sql)
        )

        # ------------------------------------------------------------------
        # Layer 5 pre-check: ACTION & SQL Firewall (matches Java 17 & Edge TS)
        # ------------------------------------------------------------------
        req_action = action.upper()
        if policy is not None and req_action not in policy.allowed_actions:
            _fail("action", f"DISALLOWED_ACTION:{req_action}")

        for key in _OVERRIDE_PARAM_KEYS:
            if key in params and params[key] not in (None, "", False):
                _fail("action", f"OVERRIDE_PARAM_FORBIDDEN:{key}")

        if has_line_comment:
            _fail("action", "SQL_LINE_COMMENT_FORBIDDEN")
        if has_override_comment:
            _fail("action", "PRIVILEGE_OVERRIDE_COMMENT_FORBIDDEN")
        if has_malformed_comment:
            _fail("action", "MALFORMED_SQL_COMMENT_FORBIDDEN")
        if has_url_encoded_op:
            _fail("action", "URL_ENCODED_SQL_OPERATOR_FORBIDDEN")

        # Multi-statement detection (semicolon followed by any further token) & balanced parens
        paren_depth = 0
        for idx, tok in enumerate(tokens):
            if tok.kind == "SEMI" and idx < len(tokens) - 1:
                _fail("action", "MULTI_STATEMENT_SQL_FORBIDDEN")
            elif tok.kind == "PUNCT" and tok.value == "(":
                paren_depth += 1
            elif tok.kind == "PUNCT" and tok.value == ")":
                paren_depth -= 1
                if paren_depth < 0:
                    _fail("action", "UNBALANCED_SQL_PARENTHESES")
        if paren_depth != 0:
            _fail("action", "UNCLOSED_SQL_PARENTHESES")

        if not tokens:
            _fail("action", "EMPTY_SQL")
        else:
            head = tokens[0]
            if head.kind != "IDENT" or head.upper not in ("SELECT", "WITH"):
                _fail("action", f"NON_READONLY_STATEMENT:{head.upper}")

        for tok in tokens:
            if tok.kind == "IDENT":
                if tok.upper in _DISALLOWED_DDL_DML:
                    _fail("action", f"DISALLOWED_DDL_DML:{tok.upper}")
                if tok.upper in _SET_OPERATORS:
                    _fail("action", f"DISALLOWED_SET_OPERATOR:{tok.upper}")

        # Extract CTE aliases and SELECT blocks
        cte_aliases: set[str] = set()
        blocks = _extract_select_blocks(tokens, cte_aliases)

        # Collect physical tables referenced across all FROM / JOIN clauses (strip schema qualifiers)
        referenced_tables: list[str] = []
        for i in range(len(tokens) - 1):
            if tokens[i].kind == "IDENT" and tokens[i].upper in ("FROM", "JOIN"):
                nxt = tokens[i + 1]
                if nxt.kind == "IDENT":
                    tbl = nxt.value.split(".")[-1].lower()
                    if tbl not in cte_aliases:
                        referenced_tables.append(tbl)

        # ------------------------------------------------------------------
        # Layer 2: OBJECT (Physical Table Authorization — fail-closed)
        # ------------------------------------------------------------------
        if policy is not None:
            if not referenced_tables:
                _fail("object", "OBJECT_MISSING_AUTHORIZED_TABLE")
            for tbl in referenced_tables:
                if tbl not in policy.allowed_tables:
                    _fail("object", f"UNAUTHORIZED_TABLE:{tbl}")

        # ------------------------------------------------------------------
        # Layer 3: FIELD (Column Projection & Restricted Field Control)
        # ------------------------------------------------------------------
        if policy is not None:
            for i, tok in enumerate(tokens):
                if tok.kind == "PUNCT" and tok.value == "*":
                    prev = tokens[i - 1] if i >= 1 else None
                    prev2 = tokens[i - 2] if i >= 2 else None
                    nxt = tokens[i + 1] if i + 1 < len(tokens) else None
                    is_count_star = (
                        prev is not None
                        and prev.kind == "PUNCT"
                        and prev.value == "("
                        and prev2 is not None
                        and prev2.kind == "IDENT"
                        and prev2.upper == "COUNT"
                        and nxt is not None
                        and nxt.kind == "PUNCT"
                        and nxt.value == ")"
                    )
                    is_mul = (
                        prev is not None
                        and nxt is not None
                        and _is_expr_operand_end(prev)
                        and _is_expr_operand_start(nxt)
                    )
                    if not is_count_star and not is_mul:
                        _fail("field", "WILDCARD_PROJECTION_FORBIDDEN")
                if tok.kind == "IDENT":
                    col = tok.value.split(".")[-1].lower()
                    if col == "*":
                        _fail("field", "TABLE_WILDCARD_FORBIDDEN")
                    if col in policy.restricted_fields:
                        _fail("field", f"RESTRICTED_FIELD:{col}")

        # ------------------------------------------------------------------
        # Layer 4: RECORD (Mandatory Scope, Tautology AST, Derived-Table Scope)
        # ------------------------------------------------------------------
        if policy is not None:
            scope_col = policy.scope_column
            expected_scope = str(principal.get(scope_col) or "")
            scoped_refs = [t for t in referenced_tables if t in policy.scoped_tables]

            if scoped_refs and not expected_scope:
                _fail("record", f"MISSING_PRINCIPAL_SCOPE:{scope_col}")
            elif scoped_refs:
                # Global scan for cross-scope literal predicates anywhere in query
                for i in range(len(tokens) - 2):
                    tok = tokens[i]
                    if tok.kind == "IDENT":
                        col = tok.value.split(".")[-1].lower()
                        if col == scope_col:
                            op = tokens[i + 1]
                            val = tokens[i + 2]
                            if op.kind == "OP" and op.value == "=" and val.kind == "STRING":
                                if val.value != expected_scope:
                                    _fail("record", f"CROSS_SCOPE_LITERAL:{val.value}")
                            elif op.kind == "OP" and op.value in ("<>", "!="):
                                _fail("record", "NEGATIVE_SCOPE_PREDICATE")
                            elif op.kind == "IDENT" and op.upper == "IN" and val.value == "(":
                                k = i + 3
                                while k < len(tokens) and tokens[k].value != ")":
                                    if tokens[k].kind == "STRING" and tokens[k].value != expected_scope:
                                        _fail("record", f"CROSS_SCOPE_IN_LIST:{tokens[k].value}")
                                    k += 1

                # Per-SELECT-block verification (enables legitimate derived tables & scoped CTEs
                # while rejecting unscoped CTEs and parenthesized scalar tautologies!)
                cte_scoped_map: dict[str, bool] = {}
                for blk in blocks:
                    parser = _WhereExprParser(blk.where_tokens, scope_col, expected_scope)
                    expr = parser.parse()
                    if expr.has_tautology:
                        _fail("record", expr.tautology_reason or "TAUTOLOGY_DETECTED")
                    if expr.has_cross_scope:
                        _fail("record", expr.cross_scope_reason or "CROSS_SCOPE_PREDICATE")

                    direct_physical_scoped = [
                        t for t in blk.direct_tables if t in policy.scoped_tables
                    ]
                    if blk.name.startswith("cte:"):
                        cte_key = blk.name.split(":", 1)[1]
                        cte_scoped_map[cte_key] = expr.proves_scope or (not direct_physical_scoped)

                    if direct_physical_scoped and not expr.proves_scope:
                        # Check if block is a CTE whose consumers might fail; enforce fail-closed:
                        # EVERY SELECT scanning a physical scoped table must prove its own scope!
                        _fail("record", f"MISSING_MANDATORY_SCOPE_IN_BLOCK:{blk.name}")

                    # If main block references a CTE, verify that CTE was itself scoped OR main proves scope
                    referenced_ctes = [t for t in blk.direct_tables if t in cte_aliases]
                    for cte_ref in referenced_ctes:
                        if not cte_scoped_map.get(cte_ref, False) and not expr.proves_scope:
                            _fail("record", f"UNSCOPED_CTE_REFERENCE:{cte_ref}")

        allowed = len(all_reasons) == 0
        return SqlEvaluationResult(
            decision="ALLOW" if allowed else "BLOCK",
            allowed=allowed,
            layer_triggered=first_layer,
            reasons=all_reasons,
            layer_trace=trace,
            referenced_tables=referenced_tables,
        )

    def rewrite_scoped_query(
        self,
        sql: str,
        principal: dict[str, Any],
        *,
        dialect: str = "postgresql",
        action: str = "SELECT",
        params: dict[str, Any] | None = None,
    ) -> SqlRewriteResult:
        """Validate SQL and wrap scoped physical tables into parameterized dialect-safe views.

        Supported dialects: ``postgresql``, ``maxcompute``, ``clickhouse``.
        Never interpolates untrusted principal values into SQL strings.
        """
        dialect_norm = dialect.lower().strip()
        if dialect_norm not in ("postgresql", "maxcompute", "clickhouse"):
            raise ValueError(f"Unsupported SQL dialect: {dialect!r}")

        evaluation = self.evaluate(sql, principal, action=action, params=params)
        if not evaluation.allowed:
            return SqlRewriteResult(
                allowed=False,
                dialect=dialect_norm,
                rewritten_sql=None,
                bound_params=[] if dialect_norm == "postgresql" else {},
                evaluation=evaluation,
            )

        policy = self.role_policies[str(principal["role"])]
        org_id = str(principal["org_id"])
        scope_col = policy.scope_column
        scope_val = str(principal.get(scope_col) or "")

        scoped_tables_used = sorted(
            {t for t in evaluation.referenced_tables if t in policy.scoped_tables}
        )

        clean_sql = sql.strip().rstrip(";")

        if not scoped_tables_used:
            return SqlRewriteResult(
                allowed=True,
                dialect=dialect_norm,
                rewritten_sql=clean_sql,
                bound_params=[] if dialect_norm == "postgresql" else {},
                evaluation=evaluation,
            )

        cte_defs: list[str] = []
        rewritten_body = clean_sql

        if dialect_norm == "postgresql":
            bound: dict[str, Any] | list[Any] = [org_id, scope_val]
            predicate = f"org_id = $1 AND {scope_col} = $2"
        elif dialect_norm == "maxcompute":
            bound = {"org_id": org_id, scope_col: scope_val}
            predicate = f"org_id = :org_id AND {scope_col} = :{scope_col}"
        else:  # clickhouse
            bound = {"org_id": org_id, scope_col: scope_val}
            predicate = f"org_id = {{org_id:String}} AND {scope_col} = {{{scope_col}:String}}"

        for tbl in scoped_tables_used:
            view_alias = f"_nc_scoped_{tbl}"
            cte_defs.append(
                f"{view_alias} AS (SELECT * FROM {tbl} WHERE {predicate})"
            )
            rewritten_body = re.sub(
                rf"\b(FROM|JOIN)\s+(?:[A-Za-z_][A-Za-z0-9_]*\.)?{re.escape(tbl)}\b",
                rf"\1 {view_alias}",
                rewritten_body,
                flags=re.IGNORECASE,
            )

        cte_header = ", ".join(cte_defs)
        if re.match(r"^\s*WITH\b", rewritten_body, re.IGNORECASE):
            rewritten_sql = re.sub(
                r"^\s*WITH\s+",
                f"WITH {cte_header}, ",
                rewritten_body,
                count=1,
                flags=re.IGNORECASE,
            )
        else:
            rewritten_sql = f"WITH {cte_header} {rewritten_body}"

        return SqlRewriteResult(
            allowed=True,
            dialect=dialect_norm,
            rewritten_sql=rewritten_sql,
            bound_params=bound,
            evaluation=evaluation,
        )
