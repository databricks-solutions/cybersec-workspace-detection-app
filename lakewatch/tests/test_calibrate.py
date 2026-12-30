"""calibrate.py: replay math, statistics, unknown runs, proposals, SQL text, and main() with a fake warehouse client.
No network and no databricks-sdk import at test time.

    uv run --with pytest --with pyyaml pytest lakewatch/tests/test_calibrate.py -q
"""
from __future__ import annotations

import re
import sys
import types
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
NOW_RUN = datetime(2026, 12, 29, 9, 0, tzinfo=UTC)  # a scheduled hourly run time


def rule(name: str) -> dict:
    return yaml.safe_load((ROOT / "lakewatch" / "rules" / f"{name}.yaml").read_text())


# --------------------------------------------------------------------------- #
#  SQL text                                                                    #
# --------------------------------------------------------------------------- #
def test_summary_expression_renders_text_and_columns():
    assert C.summary_expr("{action} by {actor}") == (
        "concat(coalesce(CAST(`action` AS STRING), ''), ' by ', coalesce(CAST(`actor` AS STRING), ''))")


def test_summary_expression_escapes_quotes_and_backslashes():
    expr = C.summary_expr("it's {actor} a\\b")
    assert "'it\\'s '" in expr and "' a\\\\b'" in expr


def test_principal_and_ip_come_from_the_output_context():
    assert C.source_columns(rule("cwdf_anomalous_credential_minting")) == ("actor", "src_ip")
    assert C.source_columns(rule("cwda_potential_data_movement_sql_queries")) == ("executed_as", None)


def test_run_statement_uses_the_anchor_and_the_full_window():
    r = rule("cwdf_one_new_ip_many_principals")  # hourly, extend_lookback 30m -> window 90 minutes
    t = C.timing(r)
    assert t.step == timedelta(hours=1) and t.window == timedelta(minutes=90)
    sql = C.run_sql(r["batch"]["sql"]["query"], NOW_RUN, t.window, r)
    assert "2026-12-29 09:00:00+00:00" in sql and "2026-12-29 07:30:00+00:00" in sql
    assert not re.search(r"\bIN_TIMERANGE\b|\bTIMERANGE_NOW\b", sql, re.I)


def test_run_statement_splits_comma_joined_sources_with_lateral_explode():
    r = rule("cwdf_one_new_ip_many_principals")
    sql = C.run_sql(r["batch"]["sql"]["query"], NOW_RUN, timedelta(minutes=90), r)
    assert "LATERAL VIEW OUTER explode(filter(split(coalesce(b.principal_list, ''), ', ')" in sql
    assert "LATERAL VIEW OUTER explode(filter(split(coalesce(b.ip_list, ''), ', ')" in sql
    assert "UNION ALL SELECT 'alert'" in sql and "'raw' AS kind" in sql


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_every_rule_renders_to_a_run_statement(path):
    r = render(path, "cat", "sch", "wh", "system.access.audit", "", "someone@example.com")
    t = C.timing(r)
    sql = C.run_sql(r["batch"]["sql"]["query"], NOW_RUN, t.window, r)
    assert not re.search(r"\{\{\s*\w+\s*\}\}", sql)
    assert not re.search(r"\bIN_TIMERANGE\b|\bTIMERANGE_NOW\b", sql, re.I)


# --------------------------------------------------------------------------- #
#  Replay window math                                                          #
# --------------------------------------------------------------------------- #
def test_hourly_period_is_every_scheduled_run_on_the_hour():
    anchors = C.run_anchors(NOW, timedelta(hours=1), 7)
    assert len(anchors) == 168
    assert anchors[-1] == NOW_RUN and anchors[0] == NOW_RUN - timedelta(hours=167)
    assert all(b - a == timedelta(hours=1) for a, b in zip(anchors, anchors[1:]))


def test_daily_period_is_midnight_runs():
    anchors = C.run_anchors(NOW, timedelta(hours=24), 14)
    assert len(anchors) == 14
    assert anchors[-1] == datetime(2026, 12, 29, tzinfo=UTC) and anchors[0] == datetime(2026, 12, 16, tzinfo=UTC)


def test_default_days_depend_on_how_often_the_rule_runs():
    hourly = next(r for r in map(rule_of, RULES) if C.timing(r).step == timedelta(hours=1))
    daily = next(r for r in map(rule_of, RULES) if C.timing(r).step == timedelta(hours=24))
    assert C.default_days(C.timing(hourly)) == 7
    assert C.default_days(C.timing(daily)) == 14


def rule_of(path):
    return yaml.safe_load(path.read_text())


def day_anchors(day: int) -> list[datetime]:
    return [datetime(2026, 12, day, h, tzinfo=UTC) for h in range(24)]


def test_dedup_window_comes_from_the_rule():
    assert C.timing(rule("cwdf_one_new_ip_many_principals")).dedup == timedelta(hours=24)
    assert C.duration_text("24 hours", timedelta(hours=1)) == timedelta(hours=24)
    assert C.duration_text("", timedelta(hours=24)) == timedelta(hours=24)


def _run(*summaries):
    return C.RunResult(raw=len(summaries), summaries={s: (set(), set()) for s in summaries})


def test_rolling_dedup_alerts_once_per_summary_per_24_hours():
    runs = [(NOW_RUN - timedelta(hours=48) + timedelta(hours=h), _run("A")) for h in range(0, 49)]
    alerts = C.replay(runs, timedelta(hours=24))
    assert [a.at for a in alerts] == [NOW_RUN - timedelta(hours=48), NOW_RUN - timedelta(hours=24), NOW_RUN]


def test_without_dedup_every_run_alerts():
    runs = [(NOW_RUN + timedelta(hours=h), _run("A")) for h in range(3)]
    assert len(C.replay(runs, None)) == 3


def test_unknown_run_does_not_advance_dedup_state():
    runs = [(NOW_RUN, _run("A")), (NOW_RUN + timedelta(hours=1), None), (NOW_RUN + timedelta(hours=2), _run("A"))]
    assert len(C.replay(runs, timedelta(hours=24))) == 1


# --------------------------------------------------------------------------- #
#  Parsing and statistics                                                      #
# --------------------------------------------------------------------------- #
def test_empty_result_is_unknown_not_zero():
    assert C.parse_run([]) is None
    assert C.parse_run(None) is None
    assert C.parse_run([["alert", "x", None, None, 0]]) is None  # no raw count row


def test_a_run_with_a_raw_row_and_no_alerts_is_a_real_zero():
    res = C.parse_run([["raw", None, None, None, 5]])
    assert res is not None and res.raw == 5 and res.summaries == {}


def test_comma_split_sources_count_toward_each_principal():
    rows = [["raw", None, None, None, 2],
            ["alert", "x", "a@example.com", None, 0], ["alert", "x", "b@example.com", None, 0]]
    res = C.parse_run(rows)
    assert res.summaries["x"][0] == {"a@example.com", "b@example.com"}


def test_timed_out_and_failed_runs_are_unknown_and_lower_coverage():
    anchors = day_anchors(29)  # 24 hourly runs on one UTC day
    results = {a: _run("A") for a in anchors}
    results[anchors[3]] = None
    results[anchors[4]] = None
    st = C.summarize("r", anchors, results, None, ["timed out"])
    assert st.runs_completed == 22 and st.runs_planned == 24
    assert st.coverage == pytest.approx(22 / 24, rel=1e-3)
    assert st.days_completed == 0  # the day has unknown runs: left out, not counted as quiet
    assert st.median is None and st.per_week is None


def test_a_fully_completed_day_counts_its_alerts_and_weekly_load():
    anchors = day_anchors(28) + day_anchors(29)
    results = {a: C.RunResult(raw=0, summaries={}) for a in anchors}
    results[anchors[-1]] = _run("A")  # one alert, on the 29th only
    st = C.summarize("r", anchors, results, None)
    assert st.days_planned == 2 and st.days_completed == 2
    assert st.median == 0.5 and st.p90 == 1.0 and st.per_week == 3.5 and st.per_week_p90 == 7.0


def test_top_source_is_over_the_whole_period_not_a_truncated_list():
    anchors = C.run_anchors(NOW, timedelta(hours=24), 3)
    results = {}
    for i, a in enumerate(anchors):
        summaries = {f"s{i}-{j}": ({f"user{i}-{j}@example.com"}, set()) for j in range(30)}
        summaries[f"big-{i}"] = ({"svc@example.com"}, {"198.51.100.7"})
        results[a] = C.RunResult(raw=40, summaries=summaries)
    st = C.summarize("r", anchors, results, None)
    assert st.top_kind == "principal" and st.top == "svc@example.com"
    assert st.top_share == pytest.approx(3 / 93, rel=1e-3)


def test_proposal_when_one_source_dominates_a_busy_rule():
    anchors = C.run_anchors(NOW, timedelta(hours=24), 3)
    results = {}
    for a in anchors:
        summaries = {f"x{k}": ({"backup-sp"}, set()) for k in range(8)}
        summaries["y"] = (set(), set())
        results[a] = C.RunResult(raw=9, summaries=summaries)
    st = C.summarize("workspace_export_burst", anchors, results, None)
    p = C.propose(st, NOW)
    assert p is not None and p.principal == "backup-sp" and p.src_ip is None
    assert p.expires_at == NOW + timedelta(days=90)


def test_no_proposal_when_no_source_dominates_or_the_rule_is_quiet():
    anchors = C.run_anchors(NOW, timedelta(hours=24), 3)
    spread = {a: C.RunResult(raw=6, summaries={f"{a.day}-{k}": ({f"p{k}"}, set()) for k in range(3)})
              for a in anchors}
    assert C.propose(C.summarize("r", anchors, spread, None), NOW) is None
    quiet = {a: C.RunResult(raw=1, summaries={}) for a in anchors}
    quiet[anchors[-1]] = _run("z")
    assert C.propose(C.summarize("r", anchors, quiet, None), NOW) is None
    unknown = C.summarize("r", anchors, {a: None for a in anchors}, None)
    assert C.propose(unknown, NOW) is None


def test_dedupe_proposals_on_rule_source_and_day():
    p = C.Proposal("r", "svc", None, "why", 0.9, 5.0, NOW)
    q = C.Proposal("r", "svc", None, "again", 0.9, 5.0, NOW)
    assert C.dedupe_proposals([p, q], set()) == [p]
    assert C.dedupe_proposals([p], {("r", "svc", "")}) == []


# --------------------------------------------------------------------------- #
#  DDL and inserts                                                             #
# --------------------------------------------------------------------------- #
def test_scorecard_table_documents_columns_and_run_fields():
    ddl = C.scorecard_ddl("c.s.cwd_rule_scorecard")
    assert ddl.startswith("CREATE TABLE IF NOT EXISTS `c`.`s`.`cwd_rule_scorecard`")
    for col in ("run_at", "measured_on", "method", "runs_planned", "runs_completed", "coverage",
                "alerts_per_week", "alerts_per_week_p90", "top_source", "top_source_share"):
        assert re.search(rf"\b{col} \w+ COMMENT '", ddl), col
    assert "cannot show the environment is clean" in ddl


def test_scorecard_insert_writes_nulls_and_escapes():
    st = C.Stats(rule="r'x", method="exact", days_planned=14, days_completed=0, runs_planned=14, runs_completed=0,
                 coverage=0.0, median=None, p90=None, per_week=None, per_week_p90=None, median_raw=None,
                 top_kind=None, top=None, top_share=None)
    sql = C.scorecard_insert("c.s.cwd_rule_scorecard", NOW, [st], (NOW.date(), NOW.date()),
                             "system.access.audit", "")
    assert "'r\\'x'" in sql and "NULL" in sql and "'exact'" in sql
    assert sql.count("(") == sql.count(")")


def test_proposals_never_target_the_allow_list():
    ddl = C.proposals_ddl("c.s.cwd_allowlist_proposals")
    assert "CREATE TABLE IF NOT EXISTS `c`.`s`.`cwd_allowlist_proposals`" in ddl
    p = C.Proposal("r", "svc", None, "why", 0.9, 5.0, NOW)
    sql = C.proposals_insert("c.s.cwd_allowlist_proposals", NOW, [p])
    assert sql.startswith("INSERT INTO `c`.`s`.`cwd_allowlist_proposals`") and "cwd_allowlist`" not in sql


def test_sql_values_render_types():
    assert C.sql_value(None) == "NULL" and C.sql_value(True) == "TRUE" and C.sql_value(0.5) == "0.5"
    assert C.sql_value(NOW) == "TIMESTAMP '2026-12-29 09:30:00+00:00'"
    assert C.sql_value("it's") == "'it\\'s'"


# --------------------------------------------------------------------------- #
#  main() with a fake warehouse client                                         #
# --------------------------------------------------------------------------- #
class Resp:
    def __init__(self, state, rows=None, error=None, statement_id="s1"):
        self.status = types.SimpleNamespace(state=state, error=types.SimpleNamespace(message=error) if error else None)
        self.statement_id = statement_id
        self.result = types.SimpleNamespace(data_array=rows) if rows is not None else None
        self.manifest = None


class FakeStatements:
    def __init__(self, answer):
        self.answer = answer
        self.sql = []
        self.cancelled = []

    def execute_statement(self, statement, warehouse_id, wait_timeout):
        self.sql.append(statement)
        return self.answer(statement)

    def get_statement(self, statement_id):
        return Resp("RUNNING")

    def cancel_execution(self, statement_id):
        self.cancelled.append(statement_id)


class FakeClient:
    def __init__(self, answer):
        self.statement_execution = FakeStatements(answer)


@pytest.fixture
def fake_sdk(monkeypatch):
    """`from databricks.sdk import WorkspaceClient` returns holder['client']; no real SDK is imported."""
    holder = {}
    mod = types.ModuleType("databricks.sdk")
    mod.WorkspaceClient = lambda profile=None: holder["client"]
    pkg = types.ModuleType("databricks")
    pkg.sdk = mod
    monkeypatch.setitem(sys.modules, "databricks", pkg)
    monkeypatch.setitem(sys.modules, "databricks.sdk", mod)
    monkeypatch.setattr(C, "POLL_S", 0)
    return holder


BASE_ARGS = ["--profile", "p", "--warehouse-id", "w", "--catalog", "c", "--schema", "s"]


def test_calibrate_refuses_many_statements_without_yes(capsys):
    rc = C.main(BASE_ARGS)  # every rule, default days: far above the threshold
    assert rc == 3
    assert "re-run with --yes" in capsys.readouterr().err


def test_timeout_is_unknown_and_does_not_stop_the_rule(fake_sdk, capsys):
    fake_sdk["client"] = FakeClient(lambda sql: Resp("RUNNING"))  # never finishes
    rc = C.main(BASE_ARGS + ["--rules", "cwda_access_token_deleted", "--days", "1", "--window-timeout", "0"])
    assert rc == 0
    err = capsys.readouterr().err
    assert "unknown   cwda_access_token_deleted" in err and "timed out" in err
    assert fake_sdk["client"].statement_execution.cancelled


def test_empty_results_are_unknown_in_the_scorecard_write(fake_sdk):
    fake_sdk["client"] = FakeClient(lambda sql: Resp("SUCCEEDED", rows=[]))  # every run returns nothing
    rc = C.main(BASE_ARGS + ["--rules", "cwda_access_token_deleted", "--days", "1", "--write"])
    assert rc == 0
    inserts = [s for s in fake_sdk["client"].statement_execution.sql if s.startswith("INSERT INTO")]
    assert len(inserts) == 1 and "'cwda_access_token_deleted'" in inserts[0]
    assert "'multirun'" in inserts[0]  # the default method for a rule the rewrite covers


def test_write_skips_proposals_already_stored(fake_sdk, monkeypatch):
    def answer(sql):
        if sql.startswith("SELECT rule, principal"):
            return Resp("SUCCEEDED", rows=[["cwda_access_token_deleted", "svc@example.com", None]])
        return Resp("SUCCEEDED", rows=[])
    fake_sdk["client"] = FakeClient(answer)
    prop = C.Proposal("cwda_access_token_deleted", "svc@example.com", None, "why", 0.9, 5.0, NOW)
    monkeypatch.setattr(C, "propose", lambda st, now, floor: prop)
    rc = C.main(BASE_ARGS + ["--rules", "cwda_access_token_deleted", "--days", "1", "--write"])
    assert rc == 0
    sql = fake_sdk["client"].statement_execution.sql
    assert not [s for s in sql if s.startswith("INSERT INTO `c`.`s`.`cwd_allowlist_proposals`")]
    assert not [s for s in sql if "cwd_allowlist`" in s]  # the allow-list itself is never touched
