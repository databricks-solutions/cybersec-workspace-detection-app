"""Tests for benign_scenarios: the analyst-facing text, the catalog extractor, and what deploy.py sends.

    uv run --with pytest --with pyyaml pytest lakewatch/tests/test_benign_scenarios.py -q
"""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import sys
import types
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def _header(path: Path) -> dict:
    text = path.read_text()
    block = re.search(r"# MAGIC ```yaml\n(.*?)# MAGIC ```", text, re.S)
    lines = [re.sub(r"^# MAGIC ?", "", ln) for ln in block.group(1).splitlines()]
    return (yaml.safe_load("\n".join(lines)) or {}).get("dscc", {}).get("detection", {})


def test_threat_model_notebook_renders_benign_scenarios(monkeypatch):
    """A generated threat-model notebook prints every scenario of each detection in it. The text comes from the
    same benign_text() helper parse_detection_file uses. Needs databricks-sdk (the generator imports it); the
    generator builds a workspace client at import time, which this test stubs out (no workspace is contacted)."""
    sdk = pytest.importorskip("databricks.sdk")
    monkeypatch.setattr(sdk, "WorkspaceClient", lambda *a, **k: None)
    monkeypatch.syspath_prepend(str(ROOT / "lib"))
    monkeypatch.delitem(sys.modules, "notebook_generator_base", raising=False)
    import notebook_generator_base as G
    import threat_model_mappings as M

    # The notebook gets these two names from `%run ../../../lib/threat_model_mappings`.
    monkeypatch.setattr(G, "THREAT_MODEL_RISK_DESCRIPTIONS", M.THREAT_MODEL_RISK_DESCRIPTIONS, raising=False)
    path = ROOT / "base" / "detections" / "event-based" / "user_role_modified.py"
    info = _header(path)
    scenarios = info["benign_scenarios"]
    assert scenarios, "the test needs a detection with scenarios"
    config = {"name": info["name"], "description": info["description"], "objective": info["objective"],
              "severity": "", "fidelity": "", "is_binary": False, "false_positives": G.benign_text(info),
              "benign_scenarios": scenarios, "file_name": path.stem, "function_name": path.stem,
              "params": [], "defaults": {}, "full_function": "", "metadata": {}}
    text = G.generate_threat_model_notebook("ransomware", "Ransomware", "desc", {path.stem: config})
    assert "**False Positives:**" in text
    for item in scenarios:
        assert item["scenario"] in text, item["scenario"]


def test_extractor_counts_a_notebook_without_benign_scenarios_as_skipped(tmp_path, monkeypatch):
    """A notebook with no benign_scenarios key is not silently dropped: it counts as skipped and the extractor
    exits non-zero, the same way a notebook with a bad consequence class does."""
    tools = str(ROOT / "genie-agent" / "tools")
    monkeypatch.syspath_prepend(tools)
    import extract_detection_metadata as E

    (tmp_path / "lakewatch").mkdir()
    shutil.copy(ROOT / "lakewatch" / "impact_classes.yaml", tmp_path / "lakewatch" / "impact_classes.yaml")
    nb_dir = tmp_path / "base" / "detections" / "behavioral"
    nb_dir.mkdir(parents=True)
    (nb_dir / "no_scenarios.py").write_text(
        "# Databricks notebook source\n"
        "# MAGIC %md\n"
        "# MAGIC ```yaml\n"
        "# MAGIC dscc:\n"
        "# MAGIC   detection:\n"
        "# MAGIC     name: No Scenarios\n"
        "# MAGIC     description: Test detection.\n"
        "# MAGIC     objective: Test objective.\n"
        "# MAGIC     consequence: hygiene\n"
        "# MAGIC     severity: low\n"
        "# MAGIC ```\n"
        "\n# COMMAND ----------\n\n"
        "@detect(output=Output.asDataFrame)\n"
        "def no_scenarios(earliest: str = None):\n"
        "    return None\n")
    catalog = E.extract(tmp_path)
    assert catalog["summary"]["skipped"] == 1
    assert catalog["summary"]["total"] == 0
    monkeypatch.setattr(sys, "argv", ["extract", "--repo-root", str(tmp_path)])
    assert E.main() == 1


def _load_deploy():
    spec = importlib.util.spec_from_file_location("lw_deploy", ROOT / "lakewatch" / "deploy.py")
    deploy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(deploy)
    return deploy


@pytest.mark.parametrize("existing_state", ["none", "stale"])
def test_deploy_api_bodies_never_carry_benign_scenarios(monkeypatch, existing_state):
    """Every request deploy.py makes (validate, create, update) is free of benign_scenarios. "none" exercises the
    create path; "stale" makes every rule exist with an older content hash, so the update path runs."""
    deploy = _load_deploy()
    rule_files = sorted(p.stem for p in (ROOT / "lakewatch" / "rules").glob("*.yaml"))
    existing = []
    if existing_state == "stale":
        for stem in rule_files:
            found = {"name": f"rules/{stem}", "catalog_name": "cat", "schema_name": "detection", "rule_name": stem,
                     "description": "stale", "objective": "stale", "annotations": {"managed_by": deploy.MANAGED_BY},
                     "schedule": {"enabled": False}}
            found["annotations"]["content_hash"] = deploy.content_hash(
                {k: v for k, v in found.items() if k in deploy.IDENTITY or k in deploy.OWNED})
            existing.append(found)

    calls = []

    class Api:
        def do(self, method, path, query=None, body=None):
            calls.append((method, path, body))
            if method == "GET":
                return {"rules": existing}
            return {}

    class Workspace:
        def __init__(self, profile=None):
            self.api_client = Api()
            self.tables = types.SimpleNamespace(exists=lambda name: types.SimpleNamespace(table_exists=True))
            self.current_user = types.SimpleNamespace(me=lambda: types.SimpleNamespace(user_name="runner@example.com"))

    fake_sdk = types.ModuleType("databricks.sdk")
    fake_sdk.WorkspaceClient = Workspace
    monkeypatch.setitem(sys.modules, "databricks", types.ModuleType("databricks"))
    monkeypatch.setitem(sys.modules, "databricks.sdk", fake_sdk)
    monkeypatch.setattr(sys, "argv", ["deploy.py", "--profile", "p", "--catalog", "cat", "--warehouse-id", "wh"])

    assert deploy.main() == 0
    assert any(method in ("POST", "PATCH") for method, _, _ in calls), "no write request was made"
    if existing_state == "stale":
        assert any(method == "PATCH" for method, _, _ in calls), "the update path did not run"
    for method, path, body in calls:
        blob = json.dumps(body, default=str)
        assert "benign_scenarios" not in blob, f"{method} {path} carries benign_scenarios"
        if body is not None and method in ("POST", "PATCH"):
            assert "description" in blob or "rule" in body, f"{method} {path} has no rule content"
