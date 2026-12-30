"""Severity comes from one reviewed table (lakewatch/impact_classes.yaml), never from the detection itself."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lakewatch" / "tools"))
import impact  # noqa: E402

RULES = sorted((ROOT / "lakewatch" / "rules").glob("*.yaml"))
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
