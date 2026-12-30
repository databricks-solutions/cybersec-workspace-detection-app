"""deploy.py --report and --budget: pure planning and report helpers. No network.

    uv run --with pytest --with pyyaml pytest lakewatch/tests/test_deploy_budget.py -q
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lakewatch"))
import deploy as D  # noqa: E402


def rule(sev: str) -> dict:
    return {"severity": sev}


def sc(per_week: float | None, coverage: float | None = 1.0, **extra) -> dict:
    return {"alerts_per_week": per_week, "alerts_per_week_p90": None if per_week is None else per_week * 2,
            "coverage": coverage, "top_source_share": None, "top_source_kind": None, "measured_on": "2026-12-29",
            **extra}


def test_tier_of_without_an_evidence_file_is_none():
    assert D.tier_of({"rule_name": "cwdf_no_such_detection", "severity": "High"}) is None


def test_tier_of_reads_the_tier_from_the_evidence_file():
    # cwdf_*: the detection is the rule name without the prefix; cwda_*: the stem of the source notebook
    fam = {"rule_name": "cwdf_token_multi_network_rotation", "severity": "High"}
    gen = {"rule_name": "cwda_sso_config_changed", "severity": "High",
           "annotations": {"source_notebook": "base/detections/event-based/sso_config_changed.py"}}
    for rule, det in ((fam, "token_multi_network_rotation"), (gen, "sso_config_changed")):
        want = json.loads((ROOT / "lakewatch" / "evidence" / f"{det}.json").read_text())["tier"]
        assert D.detection_of(rule) == det
        assert D.tier_of(rule) == want


def test_every_shipped_rule_maps_to_the_detection_build_evidence_uses():
    sys.path.insert(0, str(ROOT / "lakewatch" / "tools"))
    import build_evidence as BE  # noqa: E402
    import yaml
    for path in sorted((ROOT / "lakewatch" / "rules").glob("cwd*_*.yaml")):
        rule = yaml.safe_load(path.read_text())
        assert D.detection_of(rule) == BE._rule_detection(rule), path.name
        assert D.tier_of(rule) in {"A", "B", "C", "D"}, path.name


def test_budget_prefers_a_better_tier_within_the_same_impact():
    rules = {"tier_b": {"severity": "High", "t": "B"}, "tier_a": {"severity": "High", "t": "A"}}
    scorecard = {"tier_b": sc(1.0), "tier_a": sc(5.0)}
    plan = D.plan_budget(rules, scorecard, budget=100, tier=lambda r: r["t"])
    assert plan.enable == ["tier_a", "tier_b"]

def test_budget_orders_by_impact_then_fewest_alerts():
    rules = {"a_low": rule("Low"), "b_high": rule("High"), "c_med": rule("Medium"), "d_high_quiet": rule("High")}
    scorecard = {"a_low": sc(0.5), "b_high": sc(3.0), "c_med": sc(0.2), "d_high_quiet": sc(1.0)}
    plan = D.plan_budget(rules, scorecard, budget=100)
    assert plan.enable == ["d_high_quiet", "b_high", "c_med", "a_low"]
    assert plan.over == [] and plan.used == pytest.approx(4.7)


def test_budget_stops_at_the_first_rule_that_would_exceed_it():
    rules = {"big_high": rule("High"), "small_low": rule("Low"), "small_high": rule("High")}
    scorecard = {"big_high": sc(20.0), "small_high": sc(1.0), "small_low": sc(0.5)}
    plan = D.plan_budget(rules, scorecard, budget=10)
    # small_high (High, 1/wk) fits; big_high (High, 20/wk) would exceed 10, so the plan stops there
    assert plan.enable == ["small_high"]
    assert plan.over == ["big_high", "small_low"]


def test_incomplete_coverage_and_missing_scorecard_are_skipped_not_enabled():
    rules = {"partial": rule("High"), "unscored": rule("High"), "ok": rule("Low")}
    scorecard = {"partial": sc(0.1, coverage=0.43), "ok": sc(0.1)}
    plan = D.plan_budget(rules, scorecard, budget=100)
    assert plan.enable == ["ok"]
    reasons = dict(plan.skipped)
    assert reasons["partial"] == "incomplete coverage (43%)"
    assert reasons["unscored"] == "no scorecard row (run calibrate.py)"


def test_coverage_at_the_threshold_is_enough_and_below_is_not():
    rules = {"at": rule("Low"), "below": rule("Low")}
    plan = D.plan_budget(rules, {"at": sc(1.0, 0.8), "below": sc(1.0, 0.79)}, budget=10)
    assert plan.enable == ["at"]


def test_rule_without_completed_windows_is_skipped():
    plan = D.plan_budget({"r": rule("High")}, {"r": sc(None, coverage=0.0)}, budget=10)
    assert plan.enable == [] and dict(plan.skipped)["r"] == "incomplete coverage (0%)"


def test_tier_hook_is_used_when_it_returns_tiers():
    rules = {"b_high": rule("High"), "a_low": rule("Low")}
    scorecard = {"b_high": sc(1.0), "a_low": sc(1.0)}
    tiers = {"b_high": "B", "a_low": "A"}
    plan = D.plan_budget(rules, scorecard, budget=10, tier=lambda r: tiers[next(k for k, v in rules.items() if v is r)])
    assert plan.enable == ["a_low", "b_high"]  # tier A before impact High


def test_zero_budget_enables_only_zero_alert_rules_ahead_of_the_stop():
    # High sorts before Low, so the noisy High rule is first and stops the plan; the quiet Low rule is not enabled
    rules = {"quiet": rule("Low"), "noisy": rule("High")}
    plan = D.plan_budget(rules, {"quiet": sc(0.0), "noisy": sc(0.5)}, budget=0)
    assert plan.enable == [] and plan.over == ["noisy", "quiet"]


def test_plan_lines_name_every_decision():
    plan = D.plan_budget({"x": rule("High"), "y": rule("Low")}, {"x": sc(1.0)}, budget=5)
    text = "\n".join(D.plan_lines(plan))
    assert "enable  x" in text and "skip    y: no scorecard row" in text


def test_scorecard_rows_are_typed_and_keep_latest_per_rule_from_the_query():
    cols = ["rule_name", "measured_on", "coverage", "alerts_per_week", "days_completed", "top_source_share", "_rn"]
    rows = [["r1", "2026-12-29", "1.0", "3.5", "14", None, 1], ["r2", "2026-12-20", "0.5", None, "7", "0.75", 1]]
    out = D.scorecard_from_rows(cols, rows)
    assert out["r1"]["alerts_per_week"] == 3.5 and out["r1"]["days_completed"] == 14
    assert out["r1"]["top_source_share"] is None and "_rn" not in out["r1"]
    assert out["r2"]["alerts_per_week"] is None and out["r2"]["top_source_share"] == 0.75


def test_report_joins_rules_and_marks_missing_rows():
    rules = {"r1": {"severity": "High"}, "r2": {"severity": "Low"}}
    scorecard = {"r1": sc(3.5, top_source_share=0.88, top_source_kind="principal", measured_on="2026-12-29")}
    lines = D.report_lines(rules, scorecard)
    r1 = next(ln for ln in lines if ln.startswith("r1"))
    r2 = next(ln for ln in lines if ln.startswith("r2"))
    assert "High" in r1 and "3.5" in r1 and "88% principal" in r1 and "2026-12-29" in r1
    assert "no scorecard row" in r2
    assert lines[-1].startswith("Limit: calibration measures noise")


def test_unscored_lists_rules_without_a_row():
    assert D.unscored(["a", "b"], {"a": sc(1.0)}) == ["b"]

