# /// script
# requires-python = ">=3.10"
# dependencies = ["databricks-sdk>=0.40", "pyyaml>=6"]
# ///
"""Measure how noisy each Lakewatch rule is on YOUR audit log, before you enable it.

    uv run lakewatch/tools/calibrate.py --profile <cli-profile> --warehouse-id <id> \\
        --catalog <catalog> --schema <schema> [--audit-table system.access.audit] \\
        [--allowlist-table <catalog.schema.table>] [--rules NAME,...] [--days 14] [--write] [--dry-run]

Each selected rule runs over the last --days complete UTC days, one window per day, against the audit table.
Windows run in parallel (--concurrency) and are read-only: the script only ever issues SELECT statements.

How alerts are counted: the same way Lakewatch surfaces them. A row is an alert once its rendered
output.summary has been seen; duplicates of the same summary within one UTC day are one alert (Lakewatch
deduplicates for 24 hours). Raw rows are reported beside the alert count.

Per rule the script writes one row to <catalog>.<schema>.cwd_rule_scorecard when --write is given:
days planned and completed, coverage, median and 90th percentile daily alerts, alerts per week (median x 7
and p90 x 7), the single noisiest principal or source IP and its share of alerts, and the date measured.

A window that fails or times out is recorded as UNKNOWN, never as zero: it is left out of the median and
percentiles and lowers the coverage. It does not stop the rule or the other rules.

Allow-list proposals: when one principal or source IP produces at least half of a rule's alerts and the rule
raises more than --propose-floor alerts per week, the script proposes an allow-list row (the principal or the
IP, the rule, a reason, and an expiry 90 days out). Proposals are printed, and with --write they go to
<catalog>.<schema>.cwd_allowlist_proposals. They are NEVER written to the allow-list. A person reviews a
proposal and copies it into the allow-list table if the activity is expected.

LIMIT: calibration measures noise. It cannot prove the environment is clean: an attacker who was active during
the measured days looks like normal traffic in the numbers. For that reason this script never suppresses
anything by itself, and every report repeats this limit.

--dry-run prints the DDL and the SQL of one sample window per rule. It does not connect to the warehouse.
--profile is required: the script never picks a Databricks profile for you.
"""
from __future__ import annotations

import argparse
import math
import re
import statistics
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
from backtest import quote_table  # noqa: E402
from deploy import render  # noqa: E402
from try_fixtures import RULES, rewrite  # noqa: E402

SCORECARD = "cwd_rule_scorecard"
PROPOSALS = "cwd_allowlist_proposals"
TOP_N = 20  # principals and IPs kept per day; the top source over the period is taken from these
PROPOSAL_TTL_DAYS = 90
PRINCIPAL_KEYS = ("actor", "executed_as", "executed_by", "requester", "principal", "actor_email")
IP_KEYS = ("src_ip", "source_ip", "source_ip_address", "ip")
PLACEHOLDER = re.compile(r"\{(\w+)\}")
NOISE_LIMIT = ("Calibration measures noise. It cannot prove the environment is clean, and nothing is "
               "suppressed by this script: a person copies approved proposals into the allow-list.")


# --------------------------------------------------------------------------- #
#  Pure helpers (no network): covered by lakewatch/tests/test_calibrate.py      #
# --------------------------------------------------------------------------- #
def sql_str(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def summary_expr(template: str) -> str:
    """SQL that renders a Lakewatch output.summary template such as '{action} by {actor}'."""
    parts, pos = [], 0
    for m in PLACEHOLDER.finditer(template):
        if m.start() > pos:
            parts.append(sql_str(template[pos:m.start()]))
        parts.append(f"coalesce(CAST(`{m.group(1)}` AS STRING), '')")
        pos = m.end()
    if pos < len(template) or not parts:
        parts.append(sql_str(template[pos:]))
    return "concat(" + ", ".join(parts) + ")"


def source_columns(rule: dict) -> tuple[str | None, str | None]:
    """The output columns that name the principal and the source IP, from the rule's output.context."""
    ctx = (rule.get("output") or {}).get("context") or {}

    def pick(keys):
        for k in keys:
            m = re.fullmatch(r"\s*\{(\w+)\}\s*", str(ctx.get(k, "")))
            if m:
                return m.group(1)
        return None

    return pick(PRINCIPAL_KEYS), pick(IP_KEYS)


def window_sql(query: str, anchor: datetime, window: timedelta, rule: dict) -> str:
    """One statement: raw rows, distinct alerts, and the top principals and IPs for one window."""
    principal, ip = source_columns(rule)
    p = f"CAST(`{principal}` AS STRING)" if principal else "CAST(NULL AS STRING)"
    i = f"CAST(`{ip}` AS STRING)" if ip else "CAST(NULL AS STRING)"
    body = rewrite(query, anchor, window)
    return (
        "WITH s AS (\n"
        f"  SELECT {summary_expr(rule['output']['summary'])} AS summary, {p} AS principal, {i} AS src_ip\n"
        f"  FROM (\n{body}\n  ) AS r\n"
        "), d AS (SELECT DISTINCT summary, principal, src_ip FROM s)\n"
        "SELECT 'raw' AS dim, CAST(NULL AS STRING) AS val, CAST(count(*) AS BIGINT) AS n FROM s\n"
        "UNION ALL SELECT 'alerts', CAST(NULL AS STRING), CAST(count(DISTINCT summary) AS BIGINT) FROM s\n"
        "UNION ALL SELECT * FROM (SELECT 'principal' AS dim, principal AS val, "
        f"CAST(count(DISTINCT summary) AS BIGINT) AS n FROM d WHERE principal IS NOT NULL "
        f"GROUP BY principal ORDER BY n DESC LIMIT {TOP_N})\n"
        "UNION ALL SELECT * FROM (SELECT 'src_ip' AS dim, src_ip AS val, "
        f"CAST(count(DISTINCT summary) AS BIGINT) AS n FROM d WHERE src_ip IS NOT NULL "
        f"GROUP BY src_ip ORDER BY n DESC LIMIT {TOP_N})"
    )


def day_windows(now: datetime, days: int) -> list[tuple[date, datetime, datetime]]:
    """The last `days` complete UTC days, oldest first: (day, start, end). Today is not included."""
    today = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    out = []
    for k in range(days, 0, -1):
        start = today - timedelta(days=k)
        out.append((start.date(), start, start + timedelta(days=1)))
    return out


@dataclass
class DayResult:
    day: date
    raw: int
    alerts: int
    principals: dict[str, int] = field(default_factory=dict)
    ips: dict[str, int] = field(default_factory=dict)


def parse_window(rows: list[list]) -> DayResult:
    """Turn the rows of window_sql() into a DayResult. `day` is filled in by the caller."""
    res = DayResult(day=None, raw=0, alerts=0)
    for dim, val, n in rows:
        if dim == "raw":
            res.raw = int(n)
        elif dim == "alerts":
            res.alerts = int(n)
        elif dim == "principal":
            res.principals[val] = int(n)
        elif dim == "src_ip":
            res.ips[val] = int(n)
    return res


def percentile(values: list[float], q: float) -> float:
    """Nearest-rank percentile."""
    s = sorted(values)
    return float(s[max(1, math.ceil(q * len(s))) - 1])


@dataclass
class Stats:
    rule: str
    days_planned: int
    days_completed: int
    coverage: float
    median: float | None
    p90: float | None
    per_week: float | None
    per_week_p90: float | None
    median_raw: float | None
    top_kind: str | None
    top: str | None
    top_share: float | None
    failed_days: list[str]


def summarize(rule: str, planned: int, days: list[DayResult | None], failed: list[str]) -> Stats:
    """Per-rule statistics. None entries are unknown windows: they are left out, never counted as zero."""
    done = [d for d in days if d is not None]
    n = len(done)
    coverage = n / planned if planned else 0.0
    if not done:
        return Stats(rule, planned, 0, 0.0, None, None, None, None, None, None, None, None, failed)
    alerts = [float(d.alerts) for d in done]
    median = float(statistics.median(alerts))
    p90 = percentile(alerts, 0.9)
    totals = {"principal": Counter(), "src_ip": Counter()}
    for d in done:
        totals["principal"].update(d.principals)
        totals["src_ip"].update(d.ips)
    all_alerts = sum(alerts)
    best = max(((kind, val, cnt) for kind, c in totals.items() for val, cnt in c.items()),
               key=lambda t: (t[2], t[0] == "principal", t[1]), default=None)
    return Stats(
        rule=rule, days_planned=planned, days_completed=n, coverage=round(coverage, 4),
        median=median, p90=p90, per_week=median * 7, per_week_p90=p90 * 7,
        median_raw=float(statistics.median([float(d.raw) for d in done])),
        top_kind=best[0] if best else None, top=best[1] if best else None,
        top_share=(best[2] / all_alerts) if best and all_alerts else None,
        failed_days=failed,
    )


@dataclass
class Proposal:
    rule: str
    principal: str | None
    src_ip: str | None
    reason: str
    top_share: float
    per_week: float
    expires_at: datetime


def propose(st: Stats, now: datetime, floor_per_week: float = 1.0) -> Proposal | None:
    """Propose an allow-list row when one source makes half or more of a rule's alerts."""
    if st.top is None or st.top_share is None or st.top_share < 0.5:
        return None
    if st.per_week is None or st.per_week <= floor_per_week:
        return None
    kind = st.top_kind
    return Proposal(
        rule=st.rule,
        principal=st.top if kind == "principal" else None,
        src_ip=st.top if kind == "src_ip" else None,
        reason=(f"calibration on {now.date().isoformat()}: {st.top_share:.0%} of {st.rule} alerts over "
                f"{st.days_completed} days came from this {kind}; expire unless the activity is expected"),
        top_share=round(st.top_share, 4), per_week=round(st.per_week, 2),
        expires_at=now + timedelta(days=PROPOSAL_TTL_DAYS),
    )


def sql_value(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, datetime):
        return f"TIMESTAMP '{v.astimezone(UTC).strftime('%Y-%m-%d %H:%M:%S')}+00:00'"
    if isinstance(v, date):
        return f"DATE '{v.isoformat()}'"
    if isinstance(v, float):
        return repr(round(v, 6))
    if isinstance(v, int):
        return str(v)
    return sql_str(str(v))


def scorecard_ddl(table: str) -> str:
    cols = [
        ("rule_name", "STRING", "Rule name (the rule file name, without any name prefix)"),
        ("measured_on", "DATE", "UTC date calibrate.py ran"),
        ("window_from", "DATE", "First UTC day measured"),
        ("window_to", "DATE", "Last UTC day measured"),
        ("days_planned", "INT", "Days calibrated (--days)"),
        ("days_completed", "INT", "Days whose window returned a result. Failed or timed-out days are unknown, not zero"),
        ("coverage", "DOUBLE", "days_completed / days_planned. Deploy skips rules below 0.8 when budgeting"),
        ("median_daily_alerts", "DOUBLE", "Median distinct rendered alert summaries per UTC day, over completed days"),
        ("p90_daily_alerts", "DOUBLE", "90th percentile (nearest rank) of the same daily count"),
        ("alerts_per_week", "DOUBLE", "median_daily_alerts x 7: the expected weekly load"),
        ("alerts_per_week_p90", "DOUBLE", "p90_daily_alerts x 7: a busy week"),
        ("median_daily_raw_rows", "DOUBLE", "Median raw rule rows per day, before deduplication"),
        ("top_source_kind", "STRING", "principal or src_ip: which kind of source produced the most alerts"),
        ("top_source", "STRING", "The single noisiest principal or source IP"),
        ("top_source_share", "DOUBLE", "Share of all alerts over completed days from top_source"),
        ("audit_table", "STRING", "Audit table the rule read"),
        ("allowlist_table", "STRING", "Allow-list table applied during calibration (NULL = none)"),
    ]
    body = ",\n  ".join(f"{n} {t} COMMENT {sql_str(c)}" for n, t, c in cols)
    return (f"CREATE TABLE IF NOT EXISTS {quote_table(table)} (\n  {body}\n) COMMENT "
            + sql_str("Per-rule noise measured on this environment's own audit log by calibrate.py. "
                      "Measures noise only: it cannot show the environment is clean, and it suppresses nothing."))


def proposals_ddl(table: str) -> str:
    cols = [
        ("proposed_on", "DATE", "UTC date the proposal was made"),
        ("rule", "STRING", "Rule name the row would apply to (never *)"),
        ("principal", "STRING", "Principal to exclude. NULL when the source is an IP"),
        ("src_ip", "STRING", "Source IP to exclude. NULL when the source is a principal"),
        ("reason", "STRING", "Why the activity may be expected. Review before copying"),
        ("top_source_share", "DOUBLE", "Share of the rule's alerts from this source when calibrated"),
        ("alerts_per_week", "DOUBLE", "Expected weekly alerts for the rule when calibrated"),
        ("expires_at", "TIMESTAMP", "Copy as is. The allow-list row stops applying at this time"),
    ]
    body = ",\n  ".join(f"{n} {t} COMMENT {sql_str(c)}" for n, t, c in cols)
    return (f"CREATE TABLE IF NOT EXISTS {quote_table(table)} (\n  {body}\n) COMMENT "
            + sql_str("Allow-list PROPOSALS from calibrate.py. Nothing reads this table. A person copies an "
                      "approved row into the allow-list table; nothing is added automatically."))


def scorecard_insert(table: str, measured_on: date, stats: list[Stats], window: tuple[date, date],
                     audit_table: str, allowlist_table: str) -> str:
    cols = ["rule_name", "measured_on", "window_from", "window_to", "days_planned", "days_completed", "coverage",
            "median_daily_alerts", "p90_daily_alerts", "alerts_per_week", "alerts_per_week_p90",
            "median_daily_raw_rows", "top_source_kind", "top_source", "top_source_share", "audit_table",
            "allowlist_table"]
    values = []
    for st in stats:
        row = [st.rule, measured_on, window[0], window[1], st.days_planned, st.days_completed, st.coverage,
               st.median, st.p90, st.per_week, st.per_week_p90, st.median_raw, st.top_kind, st.top,
               st.top_share, audit_table, allowlist_table or None]
        values.append("(" + ", ".join(sql_value(v) for v in row) + ")")
    return (f"INSERT INTO {quote_table(table)} ({', '.join(cols)}) VALUES\n  " + ",\n  ".join(values))


def proposals_insert(table: str, measured_on: date, props: list[Proposal]) -> str:
    values = []
    for p in props:
        row = [measured_on, p.rule, p.principal, p.src_ip, p.reason, p.top_share, p.per_week, p.expires_at]
        values.append("(" + ", ".join(sql_value(v) for v in row) + ")")
    return (f"INSERT INTO {quote_table(table)} (proposed_on, rule, principal, src_ip, reason, top_source_share, "
            "alerts_per_week, expires_at) VALUES\n  " + ",\n  ".join(values))


# --------------------------------------------------------------------------- #
#  Warehouse access (SELECT and the two calibration tables only)                #
# --------------------------------------------------------------------------- #
def run_statement(w, warehouse_id: str, sql: str, timeout_s: float) -> tuple[list[list] | None, str | None]:
    """Run one statement. Returns (rows, None) or (None, error). A statement still running at the
    deadline is cancelled and reported as an error, so the caller can record the window as unknown."""
    from databricks.sdk.service.sql import StatementState

    try:
        res = w.statement_execution.execute_statement(statement=sql, warehouse_id=warehouse_id, wait_timeout="50s")
        deadline = time.monotonic() + timeout_s
        while res.status.state in (StatementState.PENDING, StatementState.RUNNING):
            if time.monotonic() > deadline:
                try:
                    w.statement_execution.cancel_execution(res.statement_id)
                except Exception:  # best effort: the statement may already have finished
                    pass
                return None, f"timed out after {int(timeout_s)} s"
            time.sleep(2)
            res = w.statement_execution.get_statement(res.statement_id)
    except Exception as ex:  # an SDK or transport error is one unknown window, not a stopped rule
        return None, str(ex)[:300]
    if res.status.state != StatementState.SUCCEEDED:
        return None, (res.status.error.message if res.status.error else str(res.status.state))[:300]
    return list(res.result.data_array or []) if res.result else [], None


def exec_sql(w, warehouse_id: str, sql: str) -> str | None:
    """Run a DDL or INSERT on the two calibration tables. Returns an error message, or None."""
    _, err = run_statement(w, warehouse_id, sql, timeout_s=300)
    return err


def calibrate_rule(w, warehouse_id, rule_path: Path, args, windows, timeout_s: float, pool) -> Stats:
    rule = load_rendered(rule_path, args)
    query = rule["batch"]["sql"]["query"]
    futures = []
    for day, start, end in windows:
        sql = window_sql(query, end, timedelta(days=1), rule)
        futures.append((day, pool.submit(run_statement, w, warehouse_id, sql, timeout_s)))
    days, failed = [], []
    for day, fut in futures:
        rows, err = fut.result()
        if err is not None:
            days.append(None)
            failed.append(f"{day.isoformat()}: {err}")
            continue
        res = parse_window(rows)
        res.day = day
        days.append(res)
    return summarize(rule_path.stem, len(windows), days, failed)


def load_rendered(path: Path, args) -> dict:
    """The rule file rendered exactly as deploy.py renders it (placeholders, allow-list, runner)."""
    return render(path, args.catalog, args.schema, args.warehouse_id, args.audit_table,
                  args.allowlist_table, args.runner_principal)


def print_table(stats: list[Stats]) -> None:
    head = f"{'rule':52} {'days':>7} {'coverage':>8} {'med/day':>8} {'p90/day':>8} {'alerts/wk':>9} {'top source':>12}"
    print(head)
    for st in stats:
        def f(x, spec=".1f"):
            return "unknown" if x is None else format(x, spec)
        share = "—" if st.top_share is None else f"{st.top_share:.0%} {st.top_kind}"
        print(f"{st.rule:52} {st.days_completed:>3}/{st.days_planned:<3} {st.coverage:>8.0%} {f(st.median):>8} "
              f"{f(st.p90):>8} {f(st.per_week):>9} {share:>12}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", required=True, help="Databricks CLI profile (required; never auto-selected)")
    ap.add_argument("--warehouse-id", required=True, help="SQL warehouse to run the calibration queries on")
    ap.add_argument("--catalog", required=True, help="catalog for the scorecard and proposal tables")
    ap.add_argument("--schema", required=True, help="schema for the scorecard and proposal tables")
    ap.add_argument("--audit-table", default="system.access.audit", help="audit table the rules read")
    ap.add_argument("--allowlist-table", default="",
                    help="allow-list table to apply (default: none, so the numbers show the raw noise)")
    ap.add_argument("--runner-principal", default="", help="identity the rules run as (see deploy.py)")
    ap.add_argument("--rules", default="", help="comma-separated rule names (default: every rule file)")
    ap.add_argument("--days", type=int, default=14, help="complete UTC days to calibrate (default 14)")
    ap.add_argument("--concurrency", type=int, default=4, help="windows run in parallel (default 4)")
    ap.add_argument("--window-timeout", type=float, default=300.0,
                    help="seconds before a window is abandoned and recorded as unknown (default 300)")
    ap.add_argument("--propose-floor", type=float, default=1.0,
                    help="propose an allow-list row only above this many alerts per week (default 1)")
    ap.add_argument("--write", action="store_true",
                    help="write the scorecard and the proposals tables (default: print only)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the DDL and one sample window's SQL per rule; connect to nothing")
    a = ap.parse_args(argv)
    if not 1 <= a.days <= 90:
        ap.error("--days must be between 1 and 90")

    only = {x.strip() for x in a.rules.split(",") if x.strip()}
    paths = sorted(p for p in RULES.glob("*.yaml") if not only or p.stem in only)
    if only - {p.stem for p in paths}:
        print(f"unknown rule(s): {sorted(only - {p.stem for p in paths})}", file=sys.stderr)
        return 2

    now = datetime.now(UTC)
    windows = day_windows(now, a.days)
    measured_on = now.date()
    scorecard = f"{a.catalog}.{a.schema}.{SCORECARD}"
    proposals = f"{a.catalog}.{a.schema}.{PROPOSALS}"

    if a.dry_run:
        print(scorecard_ddl(scorecard) + ";\n")
        print(proposals_ddl(proposals) + ";\n")
        day, start, end = windows[-1]
        for path in paths:
            rule = load_rendered(path, a)
            print(f"-- {path.stem}: sample window {day.isoformat()} (one of {len(windows)})")
            print(window_sql(rule["batch"]["sql"]["query"], end, timedelta(days=1), rule) + ";\n")
        return 0

    from databricks.sdk import WorkspaceClient

    w = WorkspaceClient(profile=a.profile)
    all_stats: list[Stats] = []
    with ThreadPoolExecutor(max_workers=max(1, a.concurrency)) as pool:
        for path in paths:
            st = calibrate_rule(w, a.warehouse_id, path, a, windows, a.window_timeout, pool)
            all_stats.append(st)
            for msg in st.failed_days[:3]:
                print(f"unknown   {path.stem} {msg}", file=sys.stderr)

    print_table(all_stats)
    props = [p for p in (propose(st, now, a.propose_floor) for st in all_stats) if p is not None]
    if props:
        print("\nProposed allow-list rows (review, then copy into the allow-list table; nothing is added):")
        for p in props:
            who = f"principal={p.principal}" if p.principal else f"src_ip={p.src_ip}"
            print(f"  rule={p.rule} {who} expires_at={p.expires_at.isoformat()}\n    reason: {p.reason}")
    else:
        print("\nNo allow-list proposals.")
    print(NOISE_LIMIT)

    if a.write:
        window = (windows[0][0], windows[-1][0])
        for sql in [scorecard_ddl(scorecard), scorecard_insert(scorecard, measured_on, all_stats, window,
                                                                  a.audit_table, a.allowlist_table)]:
            err = exec_sql(w, a.warehouse_id, sql)
            if err:
                print(f"FAILED    scorecard: {err[:300]}", file=sys.stderr)
                return 1
        print(f"wrote     {len(all_stats)} rows to {scorecard}")
        if props:
            for sql in [proposals_ddl(proposals), proposals_insert(proposals, measured_on, props)]:
                err = exec_sql(w, a.warehouse_id, sql)
                if err:
                    print(f"FAILED    proposals: {err[:300]}", file=sys.stderr)
                    return 1
            print(f"wrote     {len(props)} proposal(s) to {proposals}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
