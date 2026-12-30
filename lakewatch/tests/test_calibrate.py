"""calibrate.py: pure helpers (rendering, statistics, proposals, SQL text). No network, no warehouse.

    uv run --with pytest --with pyyaml pytest lakewatch/tests/test_calibrate.py -q
"""
from __future__ import annotations

import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lakewatch" / "tools"))
sys.path.insert(0, str(ROOT / "lakewatch"))
import calibrate as C  # noqa: E402
from deploy import render  # noqa: E402

RULES = sorted((ROOT / "lakewatch" / "rules").glob("*.yaml"))
NOW = datetime(2026, 12, 29, 9, 30, tzinfo=UTC)


def rule(name: str) -> dict:
    return yaml.safe_load((ROOT / "lakewatch" / "rules" / f"{name}.yaml").read_text())


def test_summary_expression_renders_text_and_columns():
    expr = C.summary_expr("{action} by {actor} from {src_ip}")
    assert expr == ("concat(coalesce(CAST(`action` AS STRING), ''), ' by ', "
                    "coalesce(CAST(`actor` AS STRING), ''), ' from ', coalesce(CAST(`src_ip` AS STRING), ''))")


def test_summary_expression_escapes_quotes_and_backslashes():
    expr = C.summary_expr("it's {actor} a\\b")
    assert "'it\\'s '" in expr and "' a\\\\b'" in expr


def test_summary_expression_without_placeholders_is_a_literal():
    assert C.summary_expr("static text") == "concat('static text')"


def test_principal_and_ip_come_from_the_output_context():
    assert C.source_columns(rule("cwdf_anomalous_credential_minting")) == ("actor", "src_ip")
    assert C.source_columns(rule("cwda_potential_data_movement_sql_queries")) == ("executed_as", None)


def test_window_sql_has_no_rule_runtime_syntax_left_and_bounds_the_day():
    r = rule("cwdf_anomalous_credential_minting")
    anchor = datetime(2026, 12, 29, tzinfo=UTC)  # a window's end, as calibrate.py passes it
    sql = C.window_sql(r["batch"]["sql"]["query"], anchor, timedelta(days=1), r)
    assert not re.search(r"\bIN_TIMERANGE\b|\bTIMERANGE_NOW\b", sql, re.I)
    assert "2026-12-29 00:00:00+00:00" in sql and "2026-12-28 00:00:00+00:00" in sql
    assert "LIMIT 20" in sql and "count(DISTINCT summary)" in sql


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_every_rule_renders_to_a_window_statement(path):
    r = render(path, "cat", "sch", "wh", "system.access.audit", "", "someone@example.com")
    sql = C.window_sql(r["batch"]["sql"]["query"], datetime(2026, 12, 29, tzinfo=UTC), timedelta(days=1), r)
    assert not re.search(r"\{\{\s*\w+\s*\}\}", sql) and not re.search(r"\bIN_TIMERANGE\b|\bTIMERANGE_NOW\b", sql, re.I)
    # the audit table (quoted by the rendering), or the literal system.query.history in the one query-history rule
    assert "`system`.`access`.`audit`" in sql or "system.query.history" in sql


def test_day_windows_are_complete_utc_days_ending_today_midnight():
    wins = C.day_windows(NOW, 3)
    assert [d.isoformat() for d, _, _ in wins] == ["2026-12-26", "2026-12-27", "2026-12-28"]
    assert wins[-1][2] == datetime(2026, 12, 29, tzinfo=UTC)
    assert all(end - start == timedelta(days=1) for _, start, end in wins)


def test_percentile_is_nearest_rank():
    xs = [1.0, 2.0, 3.0, 4.0, 10.0]
    assert C.percentile(xs, 0.9) == 10.0
    assert C.percentile(xs, 0.5) == 3.0
    assert C.percentile([7.0], 0.9) == 7.0


def test_unknown_days_are_not_counted_as_zero():
    days = [C.DayResult(day=None, raw=10, alerts=10), None, C.DayResult(day=None, raw=10, alerts=10)]
    st = C.summarize("r", 3, days, ["2026-12-27: timed out"])
    assert st.days_completed == 2 and st.coverage == pytest.approx(2 / 3, rel=1e-3)
    assert st.median == 10.0 and st.per_week == 70.0
    assert st.failed_days == ["2026-12-27: timed out"]


def test_all_windows_unknown_gives_no_numbers():
    st = C.summarize("r", 2, [None, None], ["a", "b"])
    assert st.days_completed == 0 and st.coverage == 0.0
    assert st.median is None and st.per_week is None and st.top is None and st.top_share is None


def test_weekly_load_and_top_source_share():
    days = [
        C.DayResult(None, raw=40, alerts=4, principals={"svc-a": 3, "bob": 1}, ips={"198.51.100.7": 4}),
        C.DayResult(None, raw=30, alerts=2, principals={"svc-a": 2}, ips={"198.51.100.7": 1, "203.0.113.9": 1}),
        C.DayResult(None, raw=0, alerts=0),
    ]
    st = C.summarize("r", 3, days, [])
    assert st.median == 2.0 and st.per_week == 14.0 and st.median_raw == 30.0
    assert st.p90 == 4.0 and st.per_week_p90 == 28.0
    # 6 alerts in total; svc-a produced 5 (principal), the noisiest IP produced 5 too: principal wins the tie
    assert (st.top_kind, st.top) == ("principal", "svc-a")
    assert st.top_share == pytest.approx(5 / 6, rel=1e-3)


def test_parse_window_reads_each_dimension():
    rows = [["raw", None, 12], ["alerts", None, 3], ["principal", "svc", 2], ["src_ip", "198.51.100.1", 3]]
    res = C.parse_window(rows)
    assert (res.raw, res.alerts, res.principals, res.ips) == (12, 3, {"svc": 2}, {"198.51.100.1": 3})


def test_proposal_when_one_source_dominates_a_busy_rule():
    days = [C.DayResult(None, raw=9, alerts=9, principals={"backup-sp": 8})] * 3
    st = C.summarize("workspace_export_burst", 3, days, [])
    p = C.propose(st, NOW)
    assert p is not None
    assert p.principal == "backup-sp" and p.src_ip is None and p.rule == "workspace_export_burst"
    assert p.expires_at == NOW + timedelta(days=90)
    assert "expire unless" in p.reason


def test_proposal_for_an_ip_sets_src_ip_only():
    days = [C.DayResult(None, raw=5, alerts=5, ips={"198.51.100.7": 5})] * 2
    p = C.propose(C.summarize("r", 2, days, []), NOW)
    assert p.src_ip == "198.51.100.7" and p.principal is None


def test_no_proposal_when_no_source_dominates_or_the_rule_is_quiet():
    spread = [C.DayResult(None, raw=6, alerts=6, principals={"a": 2, "b": 2, "c": 2})] * 2
    assert C.propose(C.summarize("r", 2, spread, []), NOW) is None  # top share 1/3
    quiet = [C.DayResult(None, raw=1, alerts=0), C.DayResult(None, raw=1, alerts=0),
             C.DayResult(None, raw=1, alerts=1, principals={"a": 1})]
    assert C.propose(C.summarize("r", 3, quiet, []), NOW) is None  # median 0 a day: under the 1 a week floor
    unknown = C.summarize("r", 2, [None, None], [])
    assert C.propose(unknown, NOW) is None


def test_scorecard_table_has_documented_columns_and_measured_on():
    ddl = C.scorecard_ddl("c.s.cwd_rule_scorecard")
    assert ddl.startswith("CREATE TABLE IF NOT EXISTS `c`.`s`.`cwd_rule_scorecard`")
    for col in ("measured_on", "days_completed", "coverage", "alerts_per_week", "alerts_per_week_p90",
                "top_source", "top_source_share"):
        assert re.search(rf"\b{col} \w+ COMMENT '", ddl), col
    assert "cannot show the environment is clean" in ddl


def test_proposals_table_never_targets_the_allow_list():
    ddl = C.proposals_ddl("c.s.cwd_allowlist_proposals")
    assert "CREATE TABLE IF NOT EXISTS `c`.`s`.`cwd_allowlist_proposals`" in ddl
    assert "nothing is added automatically" in ddl


def test_scorecard_insert_writes_nulls_and_escapes():
    st = C.Stats("r'x", 14, 0, 0.0, None, None, None, None, None, None, None, None, [])
    sql = C.scorecard_insert("c.s.cwd_rule_scorecard", NOW.date(), [st], (NOW.date(), NOW.date()), "system.access.audit", "")
    assert "'r\\'x'" in sql and "NULL" in sql and "DATE '2026-12-29'" in sql
    assert sql.count("(") == sql.count(")")


def test_sql_values_render_types():
    assert C.sql_value(None) == "NULL"
    assert C.sql_value(True) == "TRUE"
    assert C.sql_value(0.5) == "0.5"
    assert C.sql_value(3) == "3"
    assert C.sql_value(NOW) == "TIMESTAMP '2026-12-29 09:30:00+00:00'"
    assert C.sql_value("it's") == "'it\\'s'"


def test_proposal_insert_targets_proposals_table_only():
    p = C.propose(C.summarize("r", 1, [C.DayResult(None, raw=9, alerts=9, principals={"svc": 9})], []), NOW)
    sql = C.proposals_insert("c.s.cwd_allowlist_proposals", NOW.date(), [p])
    assert sql.startswith("INSERT INTO `c`.`s`.`cwd_allowlist_proposals`")
    assert "cwd_allowlist`" not in sql
