# /// script
# requires-python = ">=3.11"
# dependencies = ["databricks-sdk>=0.40", "pyyaml>=6"]
# ///
"""Measure how noisy each Lakewatch rule is on YOUR audit log, before you enable it.

    uv run lakewatch/tools/calibrate.py --profile <cli-profile> --warehouse-id <id> \\
        --catalog <catalog> --schema <schema> [--audit-table system.access.audit] \\
        [--allowlist-table <catalog.schema.table>] [--rules NAME,...] [--days N] [--concurrency 4] \\
        [--yes] [--write | --dry-run]

HOW IT REPLAYS A RULE. Each Lakewatch run evaluates the rule over the window schedule + extend_lookback, ending at
the run's own time: IN_TIMERANGE(x) is [run - window, run) and TIMERANGE_NOW() is the run time. This script replays
exactly that: every scheduled run in the period, anchored at its run time, with the same window (try_fixtures.rewrite).
Anchors are the scheduled boundaries (hour starts for hourly rules, UTC midnight for daily rules). Read-only: the
statements are SELECTs only.

Alerts are counted the way Lakewatch deduplicates them. A row's rendered output.summary is an alert the first time it
appears in a run; the same summary in a later run is not a new alert until deduplication_time_window (24 hours) has
passed since the last alert for it. Alerts are then grouped by the UTC day of their run for the statistics.

Default period: 7 days for rules that run at least hourly, 14 days for the rest; --days overrides it for every rule.
The number of statements is printed before anything runs. Above 200 statements the script stops unless --yes is given.

Per rule the statistics are: runs planned and completed, days planned and completed, coverage (completed runs over
planned runs), the median and 90th percentile of alerts per UTC day over days whose runs all completed, alerts per
week (median x 7, and p90 x 7), and the single noisiest principal or source IP with its share of alerts over the whole
period. The budget in deploy.py uses the MEDIAN; the p90 is shown so a busy week is visible.

A run that fails, times out, or returns an empty result set is UNKNOWN. It is never counted as zero: a day with an
unknown run is left out of the statistics, and the coverage drops. Unknown runs also do not stop the rule or the other
rules. Dedup state does not advance on an unknown run, so an alert it would have suppressed may count again later.

With --write the script writes one row per rule to <catalog>.<schema>.cwd_rule_scorecard (method, days and run counts,
run_at, measured_on, statistics), and proposals to <catalog>.<schema>.cwd_allowlist_proposals. Without --write it
prints the table and the proposals and writes nothing. --dry-run prints the DDL, the statement count, and one sample
run's SQL per rule, and connects to nothing.

Allow-list proposals: when one principal or source IP makes at least half of a rule's alerts over the period and the
rule raises more than --propose-floor alerts per week, the script proposes an allow-list row (the principal or the IP,
the rule, a reason, expiry 90 days out). Proposals are printed and, with --write, stored in cwd_allowlist_proposals
once per (rule, source, day). They are NEVER written to the allow-list. A person reviews a proposal and copies it in
if the activity is expected.

LIMIT: calibration measures noise. It cannot prove the environment is clean: an attacker active during the measured
period looks like normal traffic in the numbers. This script never suppresses anything by itself, and every report
repeats this limit.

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
from try_fixtures import RULES, dur, rewrite  # noqa: E402

SCORECARD = "cwd_rule_scorecard"
PROPOSALS = "cwd_allowlist_proposals"
PROPOSAL_TTL_DAYS = 90
CONFIRM_STATEMENTS = 200  # above this many statements the run needs --yes
DEFAULT_DAYS_FREQUENT = 7  # rules that run at least hourly
DEFAULT_DAYS_OTHER = 14
METHOD = "exact"
POLL_S = 2.0  # seconds between statement status checks (tests set this to 0)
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


_DUR_TEXT = re.compile(r"(\d+)\s*(days?|d|hours?|h|minutes?|mins?|m|seconds?|secs?|s)\b", re.I)


def duration_text(text: str, default: timedelta) -> timedelta:
    """'24 hours', '1h', '30 minutes' -> timedelta. The default when nothing parses."""
    total = timedelta()
    for n, u in _DUR_TEXT.findall(text or ""):
        u = u.lower()
        kw = "days" if u.startswith("d") else "hours" if u.startswith("h") else \
            "minutes" if u.startswith("m") else "seconds"
        total += timedelta(**{kw: int(n)})
    return total or default


@dataclass(frozen=True)
class Timing:
    step: timedelta          # schedule.at_least_every: how often Lakewatch runs
    window: timedelta        # schedule + extend_lookback: what one run reads
    dedup: timedelta | None  # a summary alerts again only after this long (None = no deduplication)


def timing(rule: dict) -> Timing:
    step = dur(rule["schedule"]["at_least_every"])
    window = step + dur(rule["timerange"]["extend_lookback"])
    dedup = None
    if rule.get("deduplication", "DEDUPLICATION_ENABLED") != "DEDUPLICATION_DISABLED":
        dedup = duration_text(str(rule.get("deduplication_time_window", "")), timedelta(hours=24))
    return Timing(step, window, dedup)


def default_days(t: Timing) -> int:
    return DEFAULT_DAYS_FREQUENT if t.step <= timedelta(hours=1) else DEFAULT_DAYS_OTHER


def run_anchors(now: datetime, step: timedelta, days: int) -> list[datetime]:
    """Scheduled run times in the period, oldest first. The last run is the most recent boundary of `step`."""
    step_s = int(step.total_seconds())
    now_s = int(now.timestamp())
    end_s = now_s - now_s % step_s
    n = max(1, days * 86400 // step_s)
    return [datetime.fromtimestamp(end_s - step_s * k, UTC) for k in range(n - 1, -1, -1)]


def run_sql(query: str, anchor: datetime, window: timedelta, rule: dict) -> str:
    """One run's statement: the raw row count, and each alert summary with its principals and IPs.

    Comma-joined principal or IP values (for example "a, b") are split into one row each, so a summary that names
    several principals counts toward each of them. An empty value yields no principal or IP, never an empty alert.
    """
    principal, ip = source_columns(rule)
    p = f"CAST(`{principal}` AS STRING)" if principal else "CAST(NULL AS STRING)"
    i = f"CAST(`{ip}` AS STRING)" if ip else "CAST(NULL AS STRING)"
    body = rewrite(query, anchor, window)
    return (
        "WITH base AS (\n"
        f"  SELECT {summary_expr(rule['output']['summary'])} AS summary, {p} AS principal_list, "
        f"{i} AS ip_list\n"
        f"  FROM (\n{body}\n  ) AS r\n"
        "), flat AS (\n"
        "  SELECT DISTINCT b.summary, pv AS principal, iv AS src_ip FROM base AS b\n"
        "  LATERAL VIEW OUTER explode(filter(split(coalesce(b.principal_list, ''), ', '), x -> x <> '')) AS pv\n"
        "  LATERAL VIEW OUTER explode(filter(split(coalesce(b.ip_list, ''), ', '), x -> x <> '')) AS iv\n"
        ")\n"
        "SELECT 'raw' AS kind, CAST(NULL AS STRING) AS summary, CAST(NULL AS STRING) AS principal, "
        "CAST(NULL AS STRING) AS src_ip, CAST(count(*) AS BIGINT) AS n FROM base\n"
        "UNION ALL SELECT 'alert', summary, principal, src_ip, CAST(0 AS BIGINT) FROM flat"
    )


@dataclass
class RunResult:
    raw: int
    summaries: dict  # summary -> (set of principals, set of IPs)


def parse_run(rows: list[list] | None) -> RunResult | None:
    """A run's result, or None when it has no usable result. An empty result set is NOT a zero-alert run: the
    statement always returns a raw count row, so a run without one is unknown."""
    if not rows:
        return None
    raw = None
    summaries: dict = {}
    for kind, summary, principal, ip, n in rows:
        if kind == "raw":
            raw = int(n)
        elif kind == "alert":
            ps, ips = summaries.setdefault(summary, (set(), set()))
            if principal is not None:
                ps.add(principal)
            if ip is not None:
                ips.add(ip)
    if raw is None:
        return None
    return RunResult(raw=raw, summaries=summaries)


@dataclass(frozen=True)
class Alert:
    at: datetime
    summary: str
    principals: tuple
    ips: tuple


def replay(runs: list[tuple[datetime, RunResult | None]], dedup: timedelta | None) -> list[Alert]:
    """Alerts in run order. A summary is a new alert unless it alerted within the dedup window before this run."""
    last: dict[str, datetime] = {}
    out: list[Alert] = []
    for anchor, res in sorted(runs, key=lambda t: t[0]):
        if res is None:
            continue
        for summary in sorted(res.summaries):
            if dedup is not None and summary in last and anchor - last[summary] < dedup:
                continue
            last[summary] = anchor
            ps, ips = res.summaries[summary]
            out.append(Alert(anchor, summary, tuple(sorted(ps)), tuple(sorted(ips))))
    return out


def percentile(values: list[float], q: float) -> float:
    """Nearest-rank percentile."""
    s = sorted(values)
    return float(s[max(1, math.ceil(q * len(s))) - 1])


@dataclass
class Stats:
    rule: str
    method: str
    days_planned: int
    days_completed: int
    runs_planned: int
    runs_completed: int
    coverage: float
    median: float | None
    p90: float | None
    per_week: float | None
    per_week_p90: float | None
    median_raw: float | None
    top_kind: str | None
    top: str | None
    top_share: float | None
    failed: list[str] = field(default_factory=list)


def summarize(rule: str, anchors: list[datetime], results: dict[datetime, RunResult | None],
              dedup: timedelta | None, failed: list[str] | None = None) -> Stats:
    """Statistics for one rule. Unknown runs are left out and never counted as zero."""
    planned = Counter(a.date() for a in anchors)
    done_runs = Counter(a.date() for a in anchors if results.get(a) is not None)
    complete = {d for d in planned if done_runs[d] == planned[d]}
    runs_completed = sum(done_runs.values())
    coverage = runs_completed / len(anchors) if anchors else 0.0
    alerts = [al for al in replay([(a, results.get(a)) for a in anchors], dedup) if al.at.date() in complete]
    per_day = Counter(al.at.date() for al in alerts)
    raw_per_day: Counter = Counter()
    for a in anchors:
        r = results.get(a)
        if r is not None and a.date() in complete:
            raw_per_day[a.date()] += r.raw
    base = Stats(rule=rule, method=METHOD, days_planned=len(planned), days_completed=len(complete),
                 runs_planned=len(anchors), runs_completed=runs_completed, coverage=round(coverage, 4),
                 median=None, p90=None, per_week=None, per_week_p90=None, median_raw=None,
                 top_kind=None, top=None, top_share=None, failed=list(failed or []))
    if not complete:
        return base
    daily = [float(per_day.get(d, 0)) for d in sorted(complete)]
    median = float(statistics.median(daily))
    p90 = percentile(daily, 0.9)
    counts = {"principal": Counter(), "src_ip": Counter()}
    for al in alerts:
        counts["principal"].update(al.principals)
        counts["src_ip"].update(al.ips)
    total = len(alerts)
    best = max(((kind, val, n) for kind, c in counts.items() for val, n in c.items()),
               key=lambda t: (t[2], t[0] == "principal", t[1]), default=None)
    base.median, base.p90 = median, p90
    base.per_week, base.per_week_p90 = median * 7, p90 * 7
    base.median_raw = float(statistics.median([float(raw_per_day[d]) for d in sorted(complete)]))
    if best and total:
        base.top_kind, base.top, base.top_share = best[0], best[1], best[2] / total
    return base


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


def dedupe_proposals(props: list[Proposal], existing: set[tuple]) -> list[Proposal]:
    """Drop proposals already stored for the same (rule, principal, IP) on the same day, and duplicates within."""
    seen = set(existing)
    out = []
    for p in props:
        key = (p.rule, p.principal or "", p.src_ip or "")
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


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
        ("run_at", "TIMESTAMP", "When this calibration ran (UTC). The latest run_at per rule is the current row"),
        ("measured_on", "DATE", "UTC date calibrate.py ran"),
        ("method", "STRING", "exact: every scheduled run replayed with its own window (no sampling)"),
        ("window_from", "DATE", "UTC day of the first run measured"),
        ("window_to", "DATE", "UTC day of the last run measured"),
        ("days_planned", "INT", "UTC days in the period"),
        ("days_completed", "INT", "UTC days whose runs all completed. Other days are unknown"),
        ("runs_planned", "INT", "Scheduled runs in the period (one per schedule step)"),
        ("runs_completed", "INT", "Runs that returned a result. Failed, timed-out or empty runs are unknown, not zero"),
        ("coverage", "DOUBLE", "runs_completed / runs_planned. deploy.py --budget skips rules below 0.8"),
        ("median_daily_alerts", "DOUBLE", "Median alerts per UTC day over completed days (deduplicated as Lakewatch)"),
        ("p90_daily_alerts", "DOUBLE", "90th percentile (nearest rank) of the same daily count"),
        ("alerts_per_week", "DOUBLE", "median_daily_alerts x 7: the figure --budget uses"),
        ("alerts_per_week_p90", "DOUBLE", "p90_daily_alerts x 7: a busy week, shown but not budgeted"),
        ("median_daily_raw_rows", "DOUBLE", "Median raw rule rows per UTC day, before deduplication"),
        ("top_source_kind", "STRING", "principal or src_ip: which kind of source produced the most alerts"),
        ("top_source", "STRING", "The single noisiest principal or source IP over the whole period"),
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


def proposals_existing_sql(table: str, day: date) -> str:
    return (f"SELECT rule, principal, src_ip FROM {quote_table(table)} "
            f"WHERE proposed_on = {sql_value(day)}")


def scorecard_insert(table: str, run_at: datetime, stats: list[Stats], window: tuple[date, date],
                     audit_table: str, allowlist_table: str) -> str:
    cols = ["rule_name", "run_at", "measured_on", "method", "window_from", "window_to", "days_planned",
            "days_completed", "runs_planned", "runs_completed", "coverage", "median_daily_alerts",
            "p90_daily_alerts", "alerts_per_week", "alerts_per_week_p90", "median_daily_raw_rows",
            "top_source_kind", "top_source", "top_source_share", "audit_table", "allowlist_table"]
    values = []
    for st in stats:
        row = [st.rule, run_at, run_at.date(), st.method, window[0], window[1], st.days_planned,
               st.days_completed, st.runs_planned, st.runs_completed, st.coverage, st.median, st.p90,
               st.per_week, st.per_week_p90, st.median_raw, st.top_kind, st.top, st.top_share, audit_table,
               allowlist_table or None]
        values.append("(" + ", ".join(sql_value(v) for v in row) + ")")
    return f"INSERT INTO {quote_table(table)} ({', '.join(cols)}) VALUES\n  " + ",\n  ".join(values)


def proposals_insert(table: str, run_at: datetime, props: list[Proposal]) -> str:
    values = []
    for p in props:
        row = [run_at.date(), p.rule, p.principal, p.src_ip, p.reason, p.top_share, p.per_week, p.expires_at]
        values.append("(" + ", ".join(sql_value(v) for v in row) + ")")
    return (f"INSERT INTO {quote_table(table)} (proposed_on, rule, principal, src_ip, reason, top_source_share, "
            "alerts_per_week, expires_at) VALUES\n  " + ",\n  ".join(values))


# --------------------------------------------------------------------------- #
#  Warehouse access (SELECT and the two calibration tables only)                #
# --------------------------------------------------------------------------- #
def _state(s) -> str:
    return str(getattr(s, "value", s))


def run_statement(w, warehouse_id: str, sql: str, timeout_s: float) -> tuple[list[list] | None, str | None]:
    """Run one statement. Returns (rows, None) or (None, error). A statement still running at the deadline is
    cancelled and reported as an error, so the caller records that run as unknown."""
    try:
        res = w.statement_execution.execute_statement(statement=sql, warehouse_id=warehouse_id, wait_timeout="50s")
        deadline = time.monotonic() + timeout_s
        while _state(res.status.state) in ("PENDING", "RUNNING"):
            if time.monotonic() > deadline:
                try:
                    w.statement_execution.cancel_execution(res.statement_id)
                except Exception:  # best effort: the statement may already have finished
                    pass
                return None, f"timed out after {int(timeout_s)} s"
            time.sleep(POLL_S)
            res = w.statement_execution.get_statement(res.statement_id)
    except Exception as ex:  # an SDK or transport error is one unknown run, not a stopped rule
        return None, str(ex)[:300]
    if _state(res.status.state) != "SUCCEEDED":
        return None, (res.status.error.message if res.status.error else _state(res.status.state))[:300]
    return (list(res.result.data_array or []) if res.result else []), None


def exec_sql(w, warehouse_id: str, sql: str) -> str | None:
    """Run a DDL or INSERT on the calibration tables. Returns an error message, or None."""
    _, err = run_statement(w, warehouse_id, sql, timeout_s=300)
    return err


def load_rendered(path: Path, args) -> dict:
    """The rule file rendered exactly as deploy.py renders it (placeholders, allow-list, runner)."""
    return render(path, args.catalog, args.schema, args.warehouse_id, args.audit_table,
                  args.allowlist_table, args.runner_principal)


def calibrate_rule(w, warehouse_id: str, rule: dict, name: str, anchors: list[datetime], timeout_s: float,
                   pool: ThreadPoolExecutor) -> Stats:
    t = timing(rule)
    query = rule["batch"]["sql"]["query"]
    futures = {a: pool.submit(run_statement, w, warehouse_id, run_sql(query, a, t.window, rule), timeout_s)
               for a in anchors}
    results: dict[datetime, RunResult | None] = {}
    failed: list[str] = []
    for a in anchors:  # oldest first, so failures are reported in order
        rows, err = futures[a].result()
        res = None
        if err is None:
            res = parse_run(rows)
            if res is None:
                err = "empty result (no raw count row)"
        if err is not None:
            failed.append(f"{a.isoformat()}: {err}")
        results[a] = res
    return summarize(name, anchors, results, t.dedup, failed)


def print_table(stats: list[Stats]) -> None:
    print(f"{'rule':46} {'runs':>11} {'coverage':>8} {'med/day':>8} {'p90/day':>8} {'alerts/wk':>9} {'top source':>18}")

    def f(x):
        return "unknown" if x is None else f"{x:.1f}"

    for st in stats:
        share = "—" if st.top_share is None else f"{st.top_share:.0%} {st.top_kind}"
        print(f"{st.rule:46} {st.runs_completed:>5}/{st.runs_planned:<5} {st.coverage:>8.0%} {f(st.median):>8} "
              f"{f(st.p90):>8} {f(st.per_week):>9} {share:>18}")


def plan_runs(paths: list[Path], args, now: datetime) -> list[tuple[Path, int, list[datetime], Timing]]:
    out = []
    for path in paths:
        rule = load_rendered(path, args)
        t = timing(rule)
        days = args.days or default_days(t)
        out.append((path, days, run_anchors(now, t.step, days), t))
    return out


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
    ap.add_argument("--days", type=int, default=None,
                    help="days to replay for every rule (default: 7 for rules that run hourly, 14 otherwise)")
    ap.add_argument("--concurrency", type=int, default=4, help="runs in flight at once (default 4)")
    ap.add_argument("--window-timeout", type=float, default=300.0,
                    help="seconds before one run is abandoned and recorded as unknown (default 300)")
    ap.add_argument("--yes", action="store_true",
                    help=f"run without asking when a calibration has more than {CONFIRM_STATEMENTS} statements")
    ap.add_argument("--propose-floor", type=float, default=1.0,
                    help="propose an allow-list row only above this many alerts per week (default 1)")
    out = ap.add_mutually_exclusive_group()
    out.add_argument("--write", action="store_true",
                     help="write the scorecard and the proposals tables (default: print only)")
    out.add_argument("--dry-run", action="store_true",
                     help="print the DDL, the statement count and one sample run per rule; connect to nothing")
    a = ap.parse_args(argv)
    if a.days is not None and not 1 <= a.days <= 90:
        ap.error("--days must be between 1 and 90")
    if a.concurrency < 1:
        ap.error("--concurrency must be at least 1")

    only = {x.strip() for x in a.rules.split(",") if x.strip()}
    paths = sorted(p for p in RULES.glob("*.yaml") if not only or p.stem in only)
    if only - {p.stem for p in paths}:
        print(f"unknown rule(s): {sorted(only - {p.stem for p in paths})}", file=sys.stderr)
        return 2

    now = datetime.now(UTC).replace(second=0, microsecond=0)  # one time for the whole calibration
    plan = plan_runs(paths, a, now)
    total = sum(len(anchors) for _, _, anchors, _ in plan)
    print(f"plan: {len(paths)} rule(s), {total} statement(s)")
    scorecard = f"{a.catalog}.{a.schema}.{SCORECARD}"
    proposals = f"{a.catalog}.{a.schema}.{PROPOSALS}"

    if a.dry_run:
        print(scorecard_ddl(scorecard) + ";\n")
        print(proposals_ddl(proposals) + ";\n")
        for path, days, anchors, t in plan:
            rule = load_rendered(path, a)
            print(f"-- {path.stem}: {len(anchors)} run(s), window {t.window}, sample run at {anchors[-1].isoformat()}")
            print(run_sql(rule["batch"]["sql"]["query"], anchors[-1], t.window, rule) + ";\n")
        return 0

    if total > CONFIRM_STATEMENTS and not a.yes:
        if sys.stdin.isatty():
            if input(f"{total} statements will run. Continue? [y/N] ").strip().lower() not in ("y", "yes"):
                print("cancelled")
                return 1
        else:
            print(f"{total} statements is more than {CONFIRM_STATEMENTS}: re-run with --yes to confirm",
                  file=sys.stderr)
            return 3

    from databricks.sdk import WorkspaceClient

    w = WorkspaceClient(profile=a.profile)
    all_stats: list[Stats] = []
    with ThreadPoolExecutor(max_workers=a.concurrency) as pool:
        for path, days, anchors, t in plan:
            rule = load_rendered(path, a)
            st = calibrate_rule(w, a.warehouse_id, rule, path.stem, anchors, a.window_timeout, pool)
            all_stats.append(st)
            for msg in st.failed[:3]:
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
        first = min(min(anchors) for _, _, anchors, _ in plan).date()
        last = max(max(anchors) for _, _, anchors, _ in plan).date()
        for sql in [scorecard_ddl(scorecard),
                    scorecard_insert(scorecard, now, all_stats, (first, last), a.audit_table, a.allowlist_table)]:
            err = exec_sql(w, a.warehouse_id, sql)
            if err:
                print(f"FAILED    scorecard: {err[:300]}", file=sys.stderr)
                return 1
        print(f"wrote     {len(all_stats)} rows to {scorecard}")
        if props:
            err = exec_sql(w, a.warehouse_id, proposals_ddl(proposals))
            existing: set = set()
            if err is None:
                rows, err = run_statement(w, a.warehouse_id, proposals_existing_sql(proposals, now.date()), 300)
                existing = {(r[0], r[1] or "", r[2] or "") for r in rows or []}
            if err:
                print(f"FAILED    proposals: {err[:300]}", file=sys.stderr)
                return 1
            fresh = dedupe_proposals(props, existing)
            if fresh:
                err = exec_sql(w, a.warehouse_id, proposals_insert(proposals, now, fresh))
                if err:
                    print(f"FAILED    proposals: {err[:300]}", file=sys.stderr)
                    return 1
            print(f"wrote     {len(fresh)} new proposal(s) to {proposals} ({len(props) - len(fresh)} already stored)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
