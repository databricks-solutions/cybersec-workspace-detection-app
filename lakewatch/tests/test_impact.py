"""Severity comes from one reviewed table (lakewatch/impact_classes.yaml), never from the detection itself."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lakewatch" / "tools"))
import impact  # noqa: E402

RULES = sorted([*(ROOT / "lakewatch" / "rules").glob("*.yaml"), *(ROOT / "lakewatch" / "templates").glob("*.yaml")])
NOTEBOOKS = sorted((ROOT / "base" / "detections").rglob("*.py"))
_YAML_BLOCK = re.compile(r"# MAGIC ```yaml\n(.*?)# MAGIC ```", re.S)


def dscc(path: Path) -> dict:
    block = _YAML_BLOCK.search(path.read_text())
    assert block, f"{path.name}: no dscc header"
    text = "\n".join(re.sub(r"^# MAGIC ?", "", ln) for ln in block.group(1).splitlines())
    return (yaml.safe_load(text) or {}).get("dscc", {}).get("detection", {})


def test_the_table_is_well_formed():
    table = impact.classes()
    assert len(table) >= 5
    for name, c in table.items():
        assert re.fullmatch(r"[a-z_]+", name)
        assert c["impact"] in impact.IMPACTS


def test_every_class_is_used():
    used = {(yaml.safe_load(p.read_text()).get("annotations") or {}).get("consequence") for p in RULES}
    used |= {dscc(p).get("consequence") for p in NOTEBOOKS}
    unused = set(impact.classes()) - used
    assert not unused, f"classes no detection uses (remove them or use them): {sorted(unused)}"


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_rule_severity_is_its_class_impact(path: Path):
    rule = yaml.safe_load(path.read_text())
    cls = (rule.get("annotations") or {}).get("consequence")
    assert rule["severity"] == impact.impact_of(cls, path.name), (
        f"{path.name}: severity {rule['severity']} but class {cls} has impact {impact.impact_of(cls, path.name)}. "
        "Change the class, or the class's impact in lakewatch/impact_classes.yaml; not the severity.")


@pytest.mark.parametrize("path", NOTEBOOKS, ids=lambda p: p.stem)
def test_notebook_severity_is_its_class_impact(path: Path):
    det = dscc(path)
    expected = impact.impact_of(det.get("consequence"), path.name)
    assert str(det.get("severity", "")).lower() == expected.lower(), (
        f"{path.name}: severity {det.get('severity')} but class {det.get('consequence')} has impact {expected}")


def test_unknown_or_missing_class_fails_loudly():
    with pytest.raises(ValueError, match="no consequence class"):
        impact.impact_of(None, "x")
    with pytest.raises(ValueError, match="unknown consequence class"):
        impact.impact_of("very_bad", "x")


def _load(name: str, path: Path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_genie_catalog_is_current():
    ext = _load("extract_detection_metadata", ROOT / "genie-agent" / "tools" / "extract_detection_metadata.py")
    want = json.dumps(ext.extract(ROOT), indent=2) + "\n"
    have = (ROOT / "genie-agent" / "agent" / "detection_catalog.json").read_text()
    assert have == want, ("genie-agent/agent/detection_catalog.json is stale: run python genie-agent/tools/"
                          "extract_detection_metadata.py --repo-root . --out genie-agent/agent/detection_catalog.json")


def test_extractor_skips_a_notebook_with_no_class(tmp_path: Path):
    ext = _load("extract_detection_metadata", ROOT / "genie-agent" / "tools" / "extract_detection_metadata.py")
    src = ROOT / "base" / "detections" / "behavioral" / "mfa_key_added.py"
    (tmp_path / "lakewatch").mkdir()
    (tmp_path / "lakewatch" / "impact_classes.yaml").write_text(impact.TABLE.read_text())
    nb = tmp_path / "base" / "detections" / "behavioral"
    nb.mkdir(parents=True)
    (nb / "x.py").write_text(re.sub(r"^# MAGIC     consequence: .*\n", "", src.read_text(), flags=re.M))
    assert ext.extract(tmp_path)["summary"]["skipped"] == 1


def test_deploy_updates_a_rule_whose_only_change_is_an_annotation():
    deploy = _load("lw_deploy", ROOT / "lakewatch" / "deploy.py")
    rule = {"rule_name": "r", "annotations": {"source": "s", "consequence": "hygiene"}}
    deployed = {"rule_name": "r", "annotations": {"source": "s", "managed_by": "m", "content_hash": "h"}}
    assert deploy.repo_annotations(deployed) != deploy.repo_annotations(rule)
    assert deploy.repo_annotations({**deployed, "annotations": {**deployed["annotations"], "consequence": "hygiene"}}) \
        == deploy.repo_annotations(rule)
