"""deploy.py main() with a fake Lakewatch/warehouse client: no network, no databricks-sdk.

    uv run --with pytest --with pyyaml pytest lakewatch/tests/test_deploy_main.py -q

Covers: no new flags behave as before; --budget alone makes no write; --budget --enable enables only the plan;
a rule the analyst disabled stays disabled; --enable without a scorecard warns.
"""
from __future__ import annotations

import sys
import types
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lakewatch"))
import deploy as D  # noqa: E402

BASE_ARGS = ["--profile", "p", "--catalog", "c", "--schema", "s", "--warehouse-id", "w"]
RULE_HI = "cwdf_command_execution_api_public_ip"   # High
RULE_LO = "cwda_access_token_deleted"               # Low
RULE_PART = "cwda_user_password_changed"            # calibrated, coverage too low


class Resp:
    def __init__(self, state="SUCCEEDED", rows=None, cols=None):
        self.status = types.SimpleNamespace(state=state, error=None)
        self.statement_id = "s"
        self.result = types.SimpleNamespace(data_array=rows) if rows is not None else None
        self.manifest = types.SimpleNamespace(schema=types.SimpleNamespace(
            columns=[types.SimpleNamespace(name=c) for c in (cols or [])])) if cols else None


SC_COLS = ["rule_name", "run_at", "measured_on", "method", "days_planned", "days_completed", "runs_planned",
           "runs_completed", "coverage", "alerts_per_week", "alerts_per_week_p90", "top_source_kind",
           "top_source", "top_source_share", "_rn"]


def scorecard_rows(present: bool):
    if not present:
        return []
    base = dict(run_at="2026-12-29 10:00:00", measured_on="2026-12-29", method="exact", days_planned="7",
                days_completed="7", runs_planned="168", top_source_kind=None, top_source=None,
                top_source_share=None, _rn="1")
    rows = [
        dict(base, rule_name=RULE_HI, runs_completed="168", coverage="1.0", alerts_per_week="2.0",
             alerts_per_week_p90="4.0"),
        dict(base, rule_name=RULE_LO, runs_completed="168", coverage="1.0", alerts_per_week="1.0",
             alerts_per_week_p90="1.0"),
        dict(base, rule_name=RULE_PART, runs_completed="84", coverage="0.5", alerts_per_week="0.5",
             alerts_per_week_p90="0.5"),
    ]
    return [[r[c] for c in SC_COLS] for r in rows]


class FakeStatements:
    def __init__(self, scorecard_present: bool):
        self.scorecard_present = scorecard_present
        self.sql = []

    def execute_statement(self, statement, warehouse_id, wait_timeout):
        self.sql.append(statement)
        if "row_number()" in statement:
            return Resp(rows=scorecard_rows(self.scorecard_present), cols=SC_COLS)
        return Resp()

    def get_statement(self, statement_id):
        return Resp()


class FakeApi:
    def __init__(self, listed):
        self.listed = listed
        self.calls = []

    def do(self, method, path, query=None, body=None):
        self.calls.append((method, path, body))
        if method == "GET" and path.endswith("/rules"):
            return {"rules": self.listed}
        return {}

    def writes(self):
        return [c for c in self.calls if c[0] != "GET" and not c[1].endswith("validateRule")]


class FakeClient:
    def __init__(self, listed=(), scorecard_present=True, allowlist_present=True):
        self.statement_execution = FakeStatements(scorecard_present)
        self.api_client = FakeApi(list(listed))
        self.tables = types.SimpleNamespace(exists=lambda full: types.SimpleNamespace(
            table_exists=allowlist_present if full.endswith("cwd_allowlist") else scorecard_present))
        self.current_user = types.SimpleNamespace(me=lambda: types.SimpleNamespace(user_name="op@example.com"))


@pytest.fixture
def run_main(monkeypatch):
    holder = {}
    mod = types.ModuleType("databricks.sdk")
    mod.WorkspaceClient = lambda profile=None: holder["client"]
    pkg = types.ModuleType("databricks")
    pkg.sdk = mod
    monkeypatch.setitem(sys.modules, "databricks", pkg)
    monkeypatch.setitem(sys.modules, "databricks.sdk", mod)
    monkeypatch.setattr(D, "POLL_S", 0)

    def run(client, *flags):
        holder["client"] = client
        monkeypatch.setattr(sys, "argv", ["deploy.py", *BASE_ARGS, *flags])
        return D.main()
    return run


def deployed(name: str, enabled: bool) -> dict:
    """A rule as Lakewatch lists it, carrying the repository's own annotations (so deploy sees it as ours)."""
    path = ROOT / "lakewatch" / "rules" / f"{name}.yaml"
    rule = D.render(path, "c", "s", "w", "system.access.audit", "", "op@example.com")
    rule["rule_name"] = name
    stamped = D.with_annotations(rule)
    return {**stamped, "name": f"rules/{name}", "schema_name": "s", "rule_name": name, "catalog_name": "c",
            "schedule": {**stamped["schedule"], "enabled": enabled}}


def enabled_creates(client) -> dict[str, bool]:
    out = {}
    for method, path, body in client.api_client.calls:
        if method == "POST" and path.endswith("/rules") and body:
            out[body["rule_name"]] = bool(body["schedule"]["enabled"])
    return out


def test_no_new_flags_still_creates_rules_as_before(run_main):
    client = FakeClient(scorecard_present=False, allowlist_present=True)
    rc = run_main(client, "--only", RULE_HI)
    assert rc == 0
    assert enabled_creates(client) == {RULE_HI: False}  # created disabled, as before
    assert not [s for s in client.statement_execution.sql if "row_number()" in s]  # no scorecard read


def test_budget_alone_makes_no_write_and_prints_the_plan(run_main, capsys):
    client = FakeClient(listed=[deployed(RULE_LO, False)], scorecard_present=True)
    rc = run_main(client, "--budget", "5")
    assert rc == 0
    assert client.api_client.writes() == []
    assert all(s.lstrip().upper().startswith("SELECT") for s in client.statement_execution.sql)
    out = capsys.readouterr().out
    assert "Budget 5 alerts/week" in out and "enable  " in out


def test_budget_with_enable_enables_only_the_plan(run_main):
    client = FakeClient(scorecard_present=True)
    rc = run_main(client, "--budget", "2.5", "--enable", "--only", ",".join([RULE_HI, RULE_LO, RULE_PART]))
    assert rc == 0
    flags = enabled_creates(client)
    assert flags.get(RULE_HI) is True          # High impact, fits (2.0 of 2.5)
    assert flags.get(RULE_LO) is False         # 2.0 + 1.0 would exceed 2.5: not enabled
    assert flags.get(RULE_PART) is False       # incomplete coverage: never enabled


def test_an_analyst_disabled_rule_stays_disabled_unless_forced(run_main):
    listed = [deployed(RULE_HI, False)]  # deployed, disabled in Lakewatch
    client = FakeClient(listed=listed, scorecard_present=True)
    run_main(client, "--budget", "10", "--enable", "--only", RULE_HI)
    # A content update may still be sent, but it must keep the analyst's disabled state.
    for method, path, body in client.api_client.writes():
        if RULE_HI in path and body:
            assert body.get("schedule", {}).get("enabled", False) is False

    client = FakeClient(listed=listed, scorecard_present=True)
    run_main(client, "--budget", "10", "--enable", "--force-enable", "--only", RULE_HI)
    writes = [c for c in client.api_client.writes() if c[0] == "PATCH"]
    assert writes and writes[0][2]["schedule"]["enabled"] is True


def test_enable_without_a_scorecard_warns_and_still_enables(run_main, capsys):
    client = FakeClient(scorecard_present=False)
    rc = run_main(client, "--enable", "--only", RULE_LO)
    assert rc == 0
    err = capsys.readouterr().err
    assert "no calibration scorecard" in err
    assert enabled_creates(client) == {RULE_LO: True}


def test_budget_without_a_scorecard_enables_nothing(run_main, capsys):
    client = FakeClient(scorecard_present=False)
    rc = run_main(client, "--budget", "10")
    assert rc == 0 and client.api_client.writes() == []
    assert "no scorecard row" in capsys.readouterr().out


def test_report_reads_only(run_main, capsys):
    client = FakeClient(listed=[], scorecard_present=True)
    rc = run_main(client, "--report", "--budget", "5")
    assert rc == 0
    assert client.api_client.writes() == []
    assert RULE_HI in capsys.readouterr().out


def test_budget_plan_keeps_live_load_and_respects_disabled_rules():
    rules = {RULE_HI: {"severity": "High"}, RULE_LO: {"severity": "Low"}, RULE_PART: {"severity": "Medium"}}
    sc = {RULE_HI: {"alerts_per_week": 2.0, "coverage": 1.0}, RULE_LO: {"alerts_per_week": 1.0, "coverage": 1.0},
          RULE_PART: {"alerts_per_week": 0.5, "coverage": 0.5}}
    plan = D.plan_budget(rules, sc, 2.5, deployed={RULE_HI: True, RULE_LO: False})
    assert plan.already == [RULE_HI] and plan.live_load == 2.0
    assert plan.kept_disabled == [RULE_LO] and plan.enable == []  # 2.0 live + 1.0 would exceed 2.5 anyway
    text = "\n".join(D.plan_lines(plan))
    assert "live load 2.0/week" in text and "kept    " + RULE_LO in text
    plan2 = D.plan_budget(rules, sc, 10, deployed={RULE_HI: True, RULE_LO: False}, force_enable=True)
    assert RULE_LO in plan2.enable and plan2.used == pytest.approx(3.0)
