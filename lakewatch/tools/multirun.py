"""One-statement replay: every scheduled run of a rule in a period, in a single SQL statement.

A per-run replay (calibrate.run_sql) reads each table once per run. This module rewrites the rule's own query so that
one statement evaluates it for every run in a chunk of the period, with the same findings per run:

  * Each table the rule bounds with IN_TIMERANGE is read ONCE for the chunk (plus the longest look-back). Each row is
    expanded to the scheduled runs whose window can contain it: the grid of run times is exploded per row, so this is
    an explode, not a cross join. Expanded rows carry run_at.
  * IN_TIMERANGE(x) becomes x >= run_at - W AND x < run_at, and TIMERANGE_NOW() becomes run_at, where run_at is the run
    of the row. A history bound (TIMERANGE_NOW() - INTERVAL k) uses the same run_at.
  * Every select that reads a per-run relation carries run_at: it is projected, added to GROUP BY (aggregates),
    PARTITION BY (windows), to joins between per-run relations (ON a.run_at = b.run_at), and to correlated subqueries.

The rewrite works on the SQL syntax tree (sqlglot, Databricks dialect), not on text. A rule whose shape it cannot
rewrite safely raises Unsupported, and the caller replays that rule per run instead (method 'exact').
calibrate.py --verify compares the rewrite with per-run replay for sampled runs before a rule is trusted.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta

import sqlglot
from sqlglot import exp

DIALECT = "databricks"
RUN = "run_at"
IN_SENTINEL = "__cw_in"  # stands for IN_TIMERANGE(x) while the SQL is parsed
NOW_SENTINEL = "__cw_now"  # stands for TIMERANGE_NOW() while the SQL is parsed
ROWS_PREFIX = "cw_rows_"  # one expanded relation per table bounded by IN_TIMERANGE
AGG_NAMES = {"count", "sum", "avg", "min", "max", "first", "last", "collect_set", "collect_list", "max_by", "min_by",
             "count_if", "approx_count_distinct", "stddev", "variance", "percentile_approx", "any_value", "bool_and",
             "bool_or", "stddev_samp", "var_samp", "median", "mode", "histogram_numeric", "sum_distinct"}
_INTERVAL = re.compile(r"INTERVAL\s*'?\s*(\d+)\s*'?\s*(DAYS?|HOURS?|MINUTES?|MINS?|SECONDS?|SECS?)\b", re.I)
_UNIT_SECONDS = {"DAY": 86400, "HOUR": 3600, "MINUTE": 60, "MIN": 60, "SECOND": 1, "SEC": 1}


class Unsupported(Exception):
    """The rule's shape is not rewritten safely. The caller replays the rule per run instead."""


def sentinelize(sql: str) -> str:
    """Replace the two replay macros with function calls the SQL parser understands."""
    sql = re.sub(r"\bIN_TIMERANGE\s*\(", f"{IN_SENTINEL}(", sql, flags=re.I)
    return re.sub(r"\bTIMERANGE_NOW\s*\(\s*\)", f"{NOW_SENTINEL}()", sql, flags=re.I)


def ts_literal(t: datetime) -> str:
    return f"TIMESTAMP '{t.astimezone(UTC).strftime('%Y-%m-%d %H:%M:%S')}+00:00'"


def interval_seconds(text: str) -> int:
    m = _INTERVAL.search(text)
    if not m:
        raise Unsupported(f"a history bound with an interval this rewrite does not read: {text[:60]}")
    return int(m.group(1)) * _UNIT_SECONDS[m.group(2).upper().rstrip("S")]


def _name_parts(table: exp.Table) -> tuple[str, ...]:
    return tuple(p.lower() for p in (table.catalog, table.db, table.name) if p)


def _is_macro(node, name: str) -> bool:
    return isinstance(node, exp.Anonymous) and node.name.lower() == name


def _own(roots: list, stop=(exp.Select, exp.Union)) -> list:
    """Nodes under `roots` that belong to the current select. Nested selects are yielded but not entered."""
    out, stack = [], list(roots)
    while stack:
        n = stack.pop()
        out.append(n)
        if not isinstance(n, stop):
            stack.extend(n.iter_expressions())
    return out


def _own_roots(sel: exp.Select) -> list:
    roots = []
    for key, val in sel.args.items():
        if key in ("from_", "with_", "joins") or val is None:
            continue
        roots.extend(val if isinstance(val, list) else [val])
    for j in sel.args.get("joins") or []:
        if j.args.get("on") is not None:
            roots.append(j.args["on"])
    return roots


def _has_aggregate(sel: exp.Select) -> bool:
    """True when the select itself aggregates. A window function (LAG(...) OVER (...), SUM(...) OVER (...)) is NOT an
    aggregate of the select, and neither is anything inside one: sqlglot models LAG as an AggFunc, so the walk stops
    at every Window node."""
    stack = list(_own_roots(sel))
    while stack:
        n = stack.pop()
        if isinstance(n, (exp.Window, exp.Select, exp.Union)):
            continue
        if isinstance(n, exp.AggFunc) or (isinstance(n, exp.Anonymous) and n.name.lower() in AGG_NAMES):
            return True
        stack.extend(n.iter_expressions())
    return False


def _windows(sel: exp.Select) -> list:
    return [n for n in _own(_own_roots(sel)) if isinstance(n, exp.Window)]


def _climb_now(n: exp.Anonymous):
    """From TIMERANGE_NOW() up through its "- INTERVAL" chain (parentheses included). Returns (top node, whether an
    interval was subtracted). `top.parent` is the comparison or BETWEEN the bound belongs to."""
    top, has_interval = n, False
    while True:
        parent = top.parent
        if isinstance(parent, exp.Paren):
            top = parent
        elif isinstance(parent, exp.Sub) and top is parent.this:
            if not isinstance(parent.expression, exp.Interval):
                raise Unsupported("TIMERANGE_NOW() arithmetic other than an interval is not rewritten")
            has_interval = True
            top = parent
        else:
            return top, has_interval


def history_columns(root: exp.Expression) -> dict[str, str]:
    """alias -> column, for every column bounded by a history predicate (TIMERANGE_NOW() - INTERVAL k). Only a bound
    that reaches back counts: a plain `expires_at > TIMERANGE_NOW()` is a per-run test on a table read in full."""
    found: dict[str, str] = {}
    for n in root.find_all(exp.Anonymous):
        if not _is_macro(n, NOW_SENTINEL):
            continue
        top, has_interval = _climb_now(n)
        if not has_interval:
            continue
        outer = top.parent
        while isinstance(outer, exp.Paren):
            top = outer
            outer = top.parent
        if isinstance(outer, exp.Between):
            col = outer.this
        elif isinstance(outer, (exp.GTE, exp.GT, exp.LTE, exp.LT, exp.EQ, exp.NEQ)):
            col = outer.expression if outer.this is top else outer.this
        else:
            continue
        if isinstance(col, exp.Column) and col.table:
            if found.get(col.table, col.name) != col.name:
                raise Unsupported("a relation is bounded by history on two different columns")
            found[col.table] = col.name
    return found


class _Rewriter:
    def __init__(self, window_s: int, time_cols: dict[str, str], rows_names: set[str]):
        self.window_s = window_s  # the IN_TIMERANGE window: schedule + extend_lookback
        self.expand_s = window_s  # widened to the longest history bound (TIMERANGE_NOW() - INTERVAL k)
        self.time_cols = dict(time_cols)  # alias -> time column, for each expanded alias
        self.rows_names = set(rows_names)  # names of the expanded relations
        self.cte_runs: set[str] = set(rows_names)  # relations that carry run_at

    # ------------------------------------------------------------------ walk
    def walk(self, node, scope: dict, ctx: str | None, correlated: bool = False) -> bool:
        """Rewrite one statement. Returns True when its output is per run (it carries run_at)."""
        if isinstance(node, exp.Union):
            left = self.walk(node.left, dict(scope), ctx)
            right = self.walk(node.right, dict(scope), ctx)
            if not (left and right):
                raise Unsupported("a UNION branch does not read a per-run relation")
            return True
        if not isinstance(node, exp.Select):
            raise Unsupported(f"statement kind {type(node).__name__} is not rewritten")
        with_ = node.args.get("with_")
        if with_ is not None:
            for cte in with_.expressions:
                if self.walk(cte.this, dict(scope), None):
                    self.cte_runs.add(cte.alias_or_name)
        items = []
        from_ = node.args.get("from_")
        if from_ is not None:
            items.append(from_.this)
        items.extend(j.this for j in node.args.get("joins") or [])
        sources = [self._source(item, scope) for item in items]
        if not any(kind for _alias, kind in sources):
            child_scope = dict(scope)
            self._subqueries(node, child_scope, ctx)
            self._substitute(node, child_scope, ctx)
            return False
        if sources[0][1] is None:
            raise Unsupported("the first FROM source is not a per-run relation")
        self._qualify(node, sources)
        p0 = sources[0][0]
        child_scope = dict(scope)
        child_scope.update({alias: kind for alias, kind in sources if kind})
        # ---- joins between per-run relations: a row only joins rows of the same run
        for idx, j in enumerate(node.args.get("joins") or [], start=1):
            alias, kind = sources[idx]
            if kind is None:
                continue
            side = (j.args.get("side") or "").upper()
            jkind = (j.args.get("kind") or "").upper()
            if side in ("RIGHT", "FULL") or j.args.get("using"):
                raise Unsupported(f"a {side} join to a per-run relation is not rewritten")
            cond = exp.EQ(this=exp.column(RUN, table=alias), expression=exp.column(RUN, table=p0))
            if j.args.get("on") is None:
                if jkind != "CROSS":
                    raise Unsupported("an implicit (comma) join to a per-run relation is not rewritten")
                j.set("on", cond)
            else:
                j.set("on", exp.and_(j.args["on"], cond))
        # ---- a correlated per-run subquery belongs to the run of the outer row
        if correlated and ctx is not None:
            node.where(exp.EQ(this=exp.column(RUN, table=p0), expression=exp.column(RUN, table=ctx)), copy=False)
        # ---- run_at is projected, grouped and partitioned
        has_star = False
        for e in node.expressions:
            if isinstance(e, exp.Star) or (isinstance(e, exp.Column) and isinstance(e.this, exp.Star)):
                has_star = True
                tbl = e.table if isinstance(e, exp.Column) else ""
                if tbl and child_scope.get(tbl) is None:
                    raise Unsupported("a star over a global relation is not rewritten")
                if not tbl and len(sources) > 1:
                    raise Unsupported("an unqualified star over several relations is not rewritten")
        if not has_star:
            node.select(exp.alias_(exp.column(RUN, table=p0), RUN), copy=False)
        group = node.args.get("group")
        if group is not None:
            if any(group.args.get(k) for k in ("cube", "rollup", "grouping_sets", "totals", "all")):
                # GROUP BY ROLLUP, CUBE, GROUPING SETS or ALL: the live verify found GROUP BY ALL in
                # cwda_ingress_control_weakened gives different rows once run_at is projected, so refuse it.
                raise Unsupported("GROUP BY ROLLUP, CUBE, GROUPING SETS or ALL is not rewritten")
            group.append("expressions", exp.column(RUN, table=p0))
        elif _has_aggregate(node):
            node.set("group", exp.Group(expressions=[exp.column(RUN, table=p0)]))
        for w in _windows(node):
            if w.args.get("partition_by"):
                w.args["partition_by"].append(exp.column(RUN, table=p0))
            else:
                w.set("partition_by", [exp.column(RUN, table=p0)])
        # ---- correlated subqueries and macros of this select
        self._subqueries(node, child_scope, p0)
        self._substitute(node, child_scope, p0)
        return True

    # ----------------------------------------------------------- helpers
    def _source(self, item, scope):
        if isinstance(item, exp.Table):
            name = item.name
            if not (item.db or item.catalog):
                if name in self.rows_names:
                    return item.alias_or_name, "rows"
                if name in self.cte_runs:
                    return item.alias_or_name, "run"
            return item.alias_or_name, None
        if isinstance(item, exp.Subquery):
            per = self.walk(item.this, dict(scope), None)
            return item.alias_or_name, ("run" if per else None)
        raise Unsupported(f"FROM source {type(item).__name__} is not rewritten")

    def _qualify(self, sel: exp.Select, sources) -> None:
        """An unqualified IN_TIMERANGE(col) in a select whose only source is per-run means that source's column."""
        if len(sources) != 1 or not sources[0][1]:
            return
        alias = sources[0][0]
        for n in _own(_own_roots(sel)):
            if _is_macro(n, IN_SENTINEL):
                arg = n.expressions[0] if n.expressions else None
                if isinstance(arg, exp.Column) and not arg.table:
                    arg.set("table", exp.to_identifier(alias))

    def _subqueries(self, sel: exp.Select, scope: dict, ctx: str | None) -> None:
        for n in _own(_own_roots(sel)):
            if not isinstance(n, (exp.Select, exp.Union)):
                continue
            parent = n.parent
            if isinstance(parent, exp.Subquery) and isinstance(parent.parent, exp.In):
                parent = parent.parent
            if isinstance(parent, exp.Exists):
                self.walk(n, dict(scope), ctx, correlated=True)
            elif isinstance(parent, exp.In):
                if self.walk(n, dict(scope), None):
                    self._in_to_exists(parent, n, ctx)
            elif self.walk(n, dict(scope), ctx):
                raise Unsupported("a scalar subquery over a per-run relation is not rewritten")

    def _in_to_exists(self, in_node: exp.In, inner: exp.Select, ctx: str | None) -> None:
        """`x IN (SELECT v, run_at ...)` over a per-run subquery becomes `EXISTS (... same v, same run_at)`. Only a
        positive IN that is a conjunct of a WHERE or HAVING qualifies: there NULL and FALSE filter the same way."""
        if ctx is None:
            raise Unsupported("IN over a per-run subquery outside a per-run relation")
        pos = in_node.parent
        while isinstance(pos, (exp.And, exp.Paren)):
            pos = pos.parent
        if not isinstance(pos, (exp.Where, exp.Having)):
            raise Unsupported("IN over a per-run subquery that is not a WHERE or HAVING conjunct is not rewritten")
        if len(inner.expressions) != 2 or inner.expressions[1].alias_or_name != RUN:
            raise Unsupported("IN over a per-run subquery with other than (value, run_at) is not rewritten")
        value = in_node.this.sql(DIALECT)
        first = inner.expressions[0]
        if isinstance(first, exp.Alias):
            first = first.this
        inner.expressions[0] = exp.alias_(first.copy(), "cw_v")
        text = (f"SELECT 1 FROM ({inner.sql(DIALECT)}) AS cw_in WHERE cw_in.cw_v = ({value}) "
                f"AND cw_in.{RUN} = {ctx}.{RUN}")
        in_node.replace(exp.Exists(this=sqlglot.parse_one(text, read=DIALECT)))

    def _substitute(self, sel: exp.Select, scope: dict, ctx: str | None) -> None:
        for n in _own(_own_roots(sel)):
            if _is_macro(n, IN_SENTINEL):
                self._replace_in(n, scope)
            elif _is_macro(n, NOW_SENTINEL):
                self._replace_now(n, scope, ctx)

    def _replace_in(self, n: exp.Anonymous, scope: dict) -> None:
        arg = n.expressions[0] if n.expressions else None
        if not isinstance(arg, exp.Column) or not arg.table:
            raise Unsupported("IN_TIMERANGE needs a column qualified by its relation")
        kind = scope.get(arg.table)
        if kind is None:
            raise Unsupported("IN_TIMERANGE on a relation that is not per run")
        if kind == "rows" and self.time_cols.get(arg.table) != arg.name:
            raise Unsupported("IN_TIMERANGE on a column that is not the expanded time column")
        col = arg.sql(DIALECT)
        run = f"{arg.table}.{RUN}"
        n.replace(sqlglot.parse_one(
            f"(({col}) >= {run} - INTERVAL '{self.window_s}' SECOND AND ({col}) < {run})", read=DIALECT))

    def _replace_now(self, n: exp.Anonymous, scope: dict, ctx: str | None) -> None:
        """TIMERANGE_NOW() becomes the run_at of the enclosing run. A bound on an expanded relation must stay inside
        what the expansion reads: a lower bound may reach back (now - INTERVAL k); an upper bound may not pass the run
        (column < now, or column <= now). Any other bound on an expanded relation is not rewritten."""
        if ctx is None:
            raise Unsupported("TIMERANGE_NOW() outside a per-run relation")
        top, has_interval = _climb_now(n)
        outer = top.parent
        while isinstance(outer, exp.Paren):
            top = outer
            outer = top.parent
        if isinstance(outer, exp.Between):
            col = outer.this
            if isinstance(col, exp.Column) and scope.get(col.table) == "rows":
                self._check_bound(col, has_interval, lower=outer.args.get("low") is top,
                                  upper=outer.args.get("high") is top, top=top)
        elif isinstance(outer, (exp.GTE, exp.GT, exp.LTE, exp.LT, exp.EQ, exp.NEQ)):
            other = outer.expression if outer.this is top else outer.this
            if isinstance(other, exp.Column) and scope.get(other.table) == "rows":
                col_left = outer.this is other
                lower = (isinstance(outer, (exp.GTE, exp.GT)) and col_left) or \
                    (isinstance(outer, (exp.LTE, exp.LT)) and not col_left)
                upper = (isinstance(outer, (exp.LTE, exp.LT)) and col_left) or \
                    (isinstance(outer, (exp.GTE, exp.GT)) and not col_left)
                self._check_bound(other, has_interval, lower=lower, upper=upper, top=top)
        elif self._mentions_rows(outer, scope):
            raise Unsupported("TIMERANGE_NOW() inside an expression on an expanded relation is not rewritten")
        n.replace(exp.column(RUN, table=ctx))  # "now - interval" keeps its interval: run_at - interval

    def _check_bound(self, col: exp.Column, has_interval: bool, lower: bool, upper: bool, top) -> None:
        if self.time_cols.get(col.table) != col.name:
            raise Unsupported("TIMERANGE_NOW() bound on a column other than the time column")
        if lower and has_interval:
            self.expand_s = max(self.expand_s, interval_seconds(top.sql(DIALECT)))
        elif upper and not has_interval:
            return  # column < run (or <= run): the expansion already reads every row before the run
        else:
            raise Unsupported("this TIMERANGE_NOW() bound on an expanded relation is not rewritten")

    @staticmethod
    def _mentions_rows(node, scope) -> bool:
        return any(isinstance(c, exp.Column) and scope.get(c.table) == "rows" for c in node.find_all(exp.Column))


def _expansion_sql(bare_table: str, time_col: str, step_s: int, window_s: int, first: datetime,
                   last: datetime) -> str:
    """Each row of the table, once, with the run_at of every scheduled run whose window can contain it.

    Candidate runs are the grid points in [t, t + window]. A row t is read by run r when t < r and r - t <= window; the
    rewritten IN_TIMERANGE predicate keeps exactly those pairs, so the candidates only need to be a superset.
    """
    c = f"t.{time_col}"
    return (
        f"SELECT t.*, {RUN} FROM {bare_table} AS t "
        f"LATERAL VIEW explode(sequence("
        f"timestamp_seconds(ceil(unix_seconds({c}) / {step_s}) * {step_s}), "
        f"timestamp_seconds(floor((unix_seconds({c}) + {window_s}) / {step_s}) * {step_s}), "
        f"INTERVAL '{step_s}' SECOND)) cw_grid AS {RUN} "
        f"WHERE {c} >= {ts_literal(first - timedelta(seconds=window_s))} AND {c} < {ts_literal(last)} "
        f"AND {RUN} >= {ts_literal(first)} AND {RUN} <= {ts_literal(last)}"
    )


def body_sql(query: str, window: timedelta, step: timedelta, first: datetime, last: datetime) -> str:
    """The rule's query for every run in [first, last] (run times on the `step` grid), with run_at on every row.

    Raises Unsupported when the rule's shape is not rewritten safely. Every real table the rule bounds with
    IN_TIMERANGE (or with a history bound) is expanded, the audit table included.
    """
    root = sqlglot.parse_one(sentinelize(query), read=DIALECT)
    # An unqualified IN_TIMERANGE(col) qualifies to the select's only real table.
    for n in list(root.find_all(exp.Anonymous)):
        if not _is_macro(n, IN_SENTINEL):
            continue
        arg = n.expressions[0] if n.expressions else None
        if not isinstance(arg, exp.Column) or arg.table:
            continue
        sel = n.find_ancestor(exp.Select)
        if sel is None:
            continue
        from_ = sel.args.get("from_")
        tables = ([from_.this] if from_ is not None else []) + [j.this for j in sel.args.get("joins") or []]
        if len(tables) == 1 and isinstance(tables[0], exp.Table) and (tables[0].db or tables[0].catalog):
            arg.set("table", exp.to_identifier(tables[0].alias_or_name))
    in_cols: dict[str, set[str]] = defaultdict(set)
    for n in root.find_all(exp.Anonymous):
        if _is_macro(n, IN_SENTINEL):
            arg = n.expressions[0] if n.expressions else None
            if isinstance(arg, exp.Column) and arg.table:
                in_cols[arg.table].add(arg.name)
    if not any(_is_macro(n, IN_SENTINEL) for n in root.find_all(exp.Anonymous)):
        raise Unsupported("the rule does not use IN_TIMERANGE")
    hist = history_columns(root)
    # Every real table bounded by IN_TIMERANGE or by a history bound is expanded, on its one time column.
    bounded: dict[str, str] = {}
    for alias in set(in_cols) | set(hist):
        cols = set(in_cols.get(alias, set()))
        if alias in hist:
            cols.add(hist[alias])
        if len(cols) != 1:
            raise Unsupported("a relation is bounded on more than one time column")
        bounded[alias] = cols.pop()
    groups: dict[tuple, dict] = {}
    for t in root.find_all(exp.Table):
        if not (t.db or t.catalog) or t.alias_or_name not in bounded:
            continue
        alias = t.alias_or_name
        g = groups.setdefault(_name_parts(t), {"refs": [], "bare": None, "aliases": {}})
        g["aliases"][alias] = bounded[alias]
        g["refs"].append(t)
        if g["bare"] is None:
            bare = t.copy()
            bare.set("alias", None)
            g["bare"] = bare.sql(dialect=DIALECT)
    names, time_cols = {}, {}
    expansions = []
    for k, (_key, g) in enumerate(sorted(groups.items())):
        if len(set(g["aliases"].values())) != 1:
            raise Unsupported("a table is bounded by different time columns")
        name = f"{ROWS_PREFIX}{k}"
        expansions.append((name, g))
        for alias, col in g["aliases"].items():
            names[alias] = name
            time_cols[alias] = col
    window_s = int(window.total_seconds())
    rw = _Rewriter(window_s, time_cols, {name for name, _g in expansions})
    for name, g in expansions:
        for t in g["refs"]:
            alias = t.alias_or_name
            t.set("this", exp.to_identifier(name))
            t.set("db", None)
            t.set("catalog", None)
            t.set("alias", exp.TableAlias(this=exp.to_identifier(alias)))
    if not rw.walk(root, {}, None):
        raise Unsupported("the output is not per run")
    step_s = int(step.total_seconds())
    ctes = []
    for name, g in expansions:
        col = next(iter(g["aliases"].values()))
        select = sqlglot.parse_one(_expansion_sql(g["bare"], col, step_s, rw.expand_s, first, last), read=DIALECT)
        ctes.append(exp.CTE(this=select, alias=exp.TableAlias(this=exp.to_identifier(name))))
    with_ = root.args.get("with_")
    if with_ is None:
        root.set("with_", exp.With(expressions=ctes))
    else:
        with_.set("expressions", ctes + list(with_.expressions))
    return root.sql(dialect=DIALECT)


def statement(query: str, window: timedelta, step: timedelta, first: datetime, last: datetime,
              summary_sql: str, principal_sql: str, ip_sql: str) -> str:
    """One statement that returns, for every run in [first, last]: the raw row count, and each alert summary with its
    principals and IP addresses. Columns: (run_epoch, kind, summary, principal, src_ip, n), the same shape as the
    per-run statement, with run_epoch = unix seconds of the run. A run with no rows still gets its 'raw' row (0).
    """
    body = body_sql(query, window, step, first, last)
    step_s = int(step.total_seconds())
    return (
        f"WITH cw_runs AS (SELECT explode(sequence({ts_literal(first)}, {ts_literal(last)}, "
        f"INTERVAL '{step_s}' SECOND)) AS {RUN}),\n"
        "cw_base AS (\n"
        f"  SELECT r.{RUN} AS {RUN}, {summary_sql} AS summary, {principal_sql} AS principal_list, "
        f"{ip_sql} AS ip_list\n"
        f"  FROM (\n{body}\n  ) AS r\n"
        "),\n"
        "cw_flat AS (\n"
        f"  SELECT DISTINCT b.{RUN}, b.summary, pv AS principal, iv AS src_ip FROM cw_base AS b\n"
        "  LATERAL VIEW OUTER explode(filter(split(coalesce(b.principal_list, ''), ', '), x -> x <> '')) AS pv\n"
        "  LATERAL VIEW OUTER explode(filter(split(coalesce(b.ip_list, ''), ', '), x -> x <> '')) AS iv\n"
        "),\n"
        "cw_raw AS (\n"
        f"  SELECT n.{RUN}, CAST(count(b.{RUN}) AS BIGINT) AS n FROM cw_runs AS n\n"
        f"  LEFT JOIN cw_base AS b ON b.{RUN} = n.{RUN} GROUP BY n.{RUN}\n"
        ")\n"
        f"SELECT unix_seconds({RUN}) AS run_epoch, 'raw' AS kind, CAST(NULL AS STRING) AS summary, "
        "CAST(NULL AS STRING) AS principal, CAST(NULL AS STRING) AS src_ip, n FROM cw_raw\n"
        f"UNION ALL SELECT unix_seconds({RUN}), 'alert', summary, principal, src_ip, CAST(0 AS BIGINT) FROM cw_flat"
    )
