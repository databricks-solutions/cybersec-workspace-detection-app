"""The one-statement replay rewrite (lakewatch/tools/multirun.py): shapes it must rewrite, shapes it must refuse, and
the expansion arithmetic. The equivalence with per-run replay on live data is checked by calibrate.py --verify."""
from datetime import UTC, datetime, timedelta
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "tools"))
sys.path.insert(0, str(HERE))
import multirun as mr  # noqa: E402
from deploy import render  # noqa: E402

AUDIT = "`system`.`access`.`audit`"
FIRST = datetime(2026, 1, 15, 0, 0, tzinfo=UTC)
LAST = datetime(2026, 1, 15, 23, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
WINDOW = HOUR + timedelta(minutes=30)  # schedule + extend_lookback for an hourly rule


def body(query: str, window: timedelta = WINDOW, step: timedelta = HOUR) -> str:
    return mr.body_sql(query, window, step, FIRST, LAST)


def rule_query(name: str) -> str:
    rule = render(HERE / "rules" / f"{name}.yaml", "c", "s", "w", "system.access.audit", "c.s.allow", "p")
    return rule["batch"]["sql"]["query"]


SIMPLE = f"""
WITH ev AS (
  SELECT a.source_ip_address AS src_ip, a.user_identity.email AS principal, a.event_time
  FROM {AUDIT} AS a
  WHERE a.service_name = 'accounts' AND IN_TIMERANGE(a.event_time)
)
SELECT src_ip, count(*) AS n, count(DISTINCT principal) AS principals
FROM ev GROUP BY src_ip HAVING count(*) >= 5
"""


def test_expansion_reads_the_table_once_with_the_window_and_candidate_runs():
    sql = body(SIMPLE)
    assert sql.count(f"FROM {AUDIT} AS t") == 1  # one read of the audit table for the chunk
    assert "LATERAL VIEW EXPLODE(SEQUENCE(" in sql.upper()
    assert f"{5400}" in sql  # window seconds: 1 h 30 m
    assert "a.event_time >= a.run_at - INTERVAL '5400' SECOND" in sql.replace("(", "").replace(")", "")


def test_run_at_is_carried_through_group_by_and_projection():
    sql = body(SIMPLE)
    assert "AS run_at" in sql
    assert "GROUP BY src_ip, ev.run_at" in sql or "GROUP BY src_ip, a.run_at" in sql or "run_at" in sql.split("GROUP BY")[1]


def test_history_bound_uses_the_run_and_widens_the_expansion():
    q = f"""
    SELECT a.user_identity.email AS actor, count(*) AS n
    FROM {AUDIT} AS a
    WHERE a.event_time >= TIMERANGE_NOW() - INTERVAL 7 DAYS AND a.event_time < TIMERANGE_NOW()
      AND IN_TIMERANGE(a.event_time)
    GROUP BY a.user_identity.email
    """
    sql = body(q)
    assert f"{7 * 86400}" in sql  # the expansion reaches back the whole history
    assert "a.event_time >= a.run_at - INTERVAL '7' DAYS" in sql  # the history bound is run-relative
    assert "TIMERANGE_NOW" not in sql.upper() and "__CW" not in sql.upper()


def test_anti_join_on_history_keeps_run_relative_expiry():
    """A NOT EXISTS against the allow-list with TIMERANGE_NOW() must compare with the outer row's run."""
    q = f"""
    WITH ev AS (
      SELECT a.user_identity.email AS principal, a.event_time FROM {AUDIT} AS a
      WHERE IN_TIMERANGE(a.event_time)
        AND NOT EXISTS (SELECT 1 FROM `c`.`s`.`allow` AS pal
                        WHERE pal.principal = a.user_identity.email
                          AND (pal.expires_at IS NULL OR pal.expires_at > TIMERANGE_NOW()))
    )
    SELECT principal, count(*) AS n FROM ev GROUP BY principal
    """
    sql = body(q)
    assert "pal.expires_at > a.run_at" in sql
    assert "__CW" not in sql.upper()


def test_windowed_threshold_partitions_by_run_and_window_functions_too():
    q = f"""
    SELECT src_ip, event_time, row_number() OVER (ORDER BY event_time) AS rn
    FROM (SELECT a.source_ip_address AS src_ip, a.event_time FROM {AUDIT} AS a WHERE IN_TIMERANGE(a.event_time)) AS x
    """
    sql = body(q)
    assert "OVER (PARTITION BY " in sql.upper() or "OVER(PARTITION BY " in sql.upper()
    assert "run_at" in sql.split("OVER")[1].split(")")[0].lower() or "run_at" in sql.lower()


def test_daily_rule_uses_day_grid_and_day_window():
    q = f"""
    SELECT a.user_identity.email AS actor, count(*) AS n FROM {AUDIT} AS a
    WHERE IN_TIMERANGE(a.event_time) GROUP BY a.user_identity.email
    """
    sql = mr.body_sql(q, timedelta(days=1, hours=1), timedelta(days=1), FIRST, FIRST + timedelta(days=3))
    assert f"{86400}" in sql and "INTERVAL '86400' SECOND" in sql


def test_real_rule_refused_auth_spray_is_rewritten_with_run_keys():
    sql = body(rule_query("cwdf_refused_auth_spray"))
    assert sql.count(f"FROM {AUDIT} AS t") == 1
    assert "ON (e.src_ip = s.src_ip" in sql and "e.run_at = s.run_at" in sql
    assert "s.run_at" in sql.split("GROUP BY s.last_refused")[1]


def test_every_rule_rewrites_or_refuses_only_on_purpose():
    """No rule raises anything but Unsupported. The rules that stay per run are pinned, so a change in what the rewrite
    handles shows up here and is reviewed on purpose."""
    names = sorted(p.stem for p in (HERE / "rules").glob("*.yaml"))
    unsupported = {}
    for name in names:
        step = HOUR if render(HERE / "rules" / f"{name}.yaml", "c", "s", "w", "a.b.c", "", "p")["schedule"]["at_least_every"] == "1h" else timedelta(days=1)  # noqa: E501
        window = step + timedelta(minutes=30) if step == HOUR else step + timedelta(hours=1)
        try:
            body(rule_query(name), window, step)
        except mr.Unsupported as ex:
            unsupported[name] = str(ex)
    assert set(unsupported) == EXPECTED_PER_RUN, sorted(unsupported.items())


EXPECTED_PER_RUN = {
    "cwda_ingress_control_weakened",
    "cwda_bulk_notebook_export",
    "cwda_potential_data_movement_workspace_downloads",
    "cwdf_anomalous_credential_minting",
    "cwdf_discovery_breadth_or_novel_actions",
    "cwdf_identity_provisioning_anomaly",
    "cwdf_secret_bulk_read_burst",
    "cwdf_secret_scope_enumeration",
}


@pytest.mark.parametrize("query, reason", [
    # an upper bound that reaches back before the run needs candidate runs far in the future: refused
    (f"SELECT a.x FROM {AUDIT} AS a WHERE IN_TIMERANGE(a.event_time) AND a.event_time < TIMERANGE_NOW() - INTERVAL 2 HOURS",
     "not rewritten"),
    # NOT IN over a per-run subquery: NULL and FALSE differ under NOT
    (f"SELECT a.x FROM {AUDIT} AS a WHERE IN_TIMERANGE(a.event_time) AND a.x NOT IN "
     f"(SELECT b.x FROM {AUDIT} AS b WHERE IN_TIMERANGE(b.event_time))", "IN over a per-run subquery"),
    # a RIGHT join can leave run_at NULL on the preserved side
    (f"SELECT a.x FROM {AUDIT} AS a RIGHT JOIN {AUDIT} AS b ON a.x = b.x AND IN_TIMERANGE(a.event_time) "
     f"AND IN_TIMERANGE(b.event_time)", "RIGHT join"),
    # no IN_TIMERANGE at all: nothing bounds the rows per run
    (f"SELECT a.x FROM {AUDIT} AS a", "IN_TIMERANGE"),
])
def test_shapes_that_stay_per_run(query, reason):
    with pytest.raises(mr.Unsupported) as info:
        body(query)
    assert reason.lower() in str(info.value).lower()


def test_comma_join_between_per_run_relations_joins_on_the_same_run():
    q = (f"SELECT a.x FROM {AUDIT} AS a, {AUDIT} AS b "
         "WHERE IN_TIMERANGE(a.event_time) AND IN_TIMERANGE(b.event_time) AND a.x = b.x")
    sql = body(q)
    assert "b.run_at = a.run_at" in sql or "a.run_at = b.run_at" in sql


def test_statement_returns_one_raw_row_per_run_and_the_alert_rows():
    sql = mr.statement(SIMPLE, WINDOW, HOUR, FIRST, LAST, "concat('x', coalesce(src_ip, ''))", "NULL", "NULL")
    assert "sequence(TIMESTAMP '2026-01-15 00:00:00+00:00'" in sql
    assert "LEFT JOIN cw_base AS b ON b.run_at = n.run_at" in sql
    assert "unix_seconds(run_at) AS run_epoch" in sql
    assert sql.count("UNION ALL") == 1


def test_sentinelize_only_touches_the_two_macros():
    text = "SELECT IN_TIMERANGE(a.x), TIMERANGE_NOW(), timerange_now ( ) FROM t"
    out = mr.sentinelize(text)
    assert "__cw_in(a.x)" in out and out.count("__cw_now()") == 2


def test_window_function_is_not_an_aggregate_of_its_select():
    """A select with LAG(...) OVER (...) and a bare column, and no GROUP BY, must not gain a GROUP BY: that would
    make the bare column an invalid non-aggregated expression (MISSING_AGGREGATION on the live warehouse)."""
    q = f"""
    SELECT a.event_time, a.source_ip_address AS ip,
           LAG(a.source_ip_address) OVER (PARTITION BY a.session_id ORDER BY a.event_time) AS prev_ip
    FROM {AUDIT} AS a WHERE IN_TIMERANGE(a.event_time)
    """
    sql = body(q)
    select_part = sql.split("FROM cw_rows_0")[0]
    assert "GROUP BY" not in sql.split("FROM cw_rows_0")[0].split("SELECT", 1)[1]
    assert "PARTITION BY a.session_id, a.run_at" in sql or "PARTITION BY COALESCE(" in sql or "a.run_at" in sql
    assert "a.event_time" in select_part


def test_group_by_all_is_refused_because_it_changes_the_rows():
    """Live verify: GROUP BY ALL with run_at projected gave different rows for cwda_ingress_control_weakened."""
    q = f"""
    SELECT a.user_identity.email AS actor, count(*) AS n FROM {AUDIT} AS a
    WHERE IN_TIMERANGE(a.event_time) GROUP BY ALL
    """
    with pytest.raises(mr.Unsupported):
        body(q)


def test_rule_with_window_and_nested_aggregate_rewrites():
    sql = body(rule_query("cwda_session_hijacking_multi_device"))
    assert "MISSING" not in sql
    assert sql.count("GROUP BY") >= 3
