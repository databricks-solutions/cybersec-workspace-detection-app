"""The Genie space carries the calibration scorecard only when the build is told where it lives, and never emits an
unfilled ${...} placeholder.

    uv run --with pytest --with pyyaml pytest lakewatch/tests/test_genie_scorecard.py -q
"""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("genie_install", ROOT / "genie-agent" / "deploy" / "install.py")
install = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(install)


def test_with_catalog_and_schema_the_scorecard_reads_the_customers_table():
    text = install.build_serialized_space("sec_cat", "lakewatch")
    assert "`sec_cat`.`lakewatch`.cwd_rule_scorecard" in text
    assert "detect_rule_scorecard" in text and "Alert budget and calibration" in text


def test_no_unfilled_placeholder_in_the_serialized_space():
    for args in ((), ("cat", "sch")):
        text = install.build_serialized_space(*args)
        assert not re.search(r"\$\{[^}]*\}", text), args
        assert json.loads(text)  # still valid JSON


def test_without_a_location_the_scorecard_example_and_routing_are_left_out():
    text = install.build_serialized_space()
    assert "cwd_rule_scorecard" not in text and "detect_rule_scorecard" not in text
    assert "Alert budget and calibration" not in text


def test_catalog_and_schema_must_be_given_together():
    with pytest.raises(SystemExit):
        install.build_serialized_space("only_catalog", None)


@pytest.mark.parametrize("bad", ["a-b", "x`y", "a.b", "x y"])
def test_location_must_be_a_plain_identifier(bad):
    with pytest.raises(SystemExit):
        install.build_serialized_space(bad, "sch")
