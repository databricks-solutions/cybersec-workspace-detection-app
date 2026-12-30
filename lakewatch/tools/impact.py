"""Read lakewatch/impact_classes.yaml: a detection's consequence class gives its impact (the rule severity).

Used by build_rules.py, genie-agent/tools/extract_detection_metadata.py and the tests. build_family_assets.py
copies a cwdf_* rule's class into its generated notebook without reading the table.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "lakewatch" / "impact_classes.yaml"
IMPACTS = ("High", "Medium", "Low")
FIELDS = ("stage", "reaches", "privilege", "blast_radius", "impact")


@lru_cache(maxsize=None)
def classes(path: Path = TABLE) -> dict[str, dict]:
    data = yaml.safe_load(path.read_text()) or {}
    out = data.get("classes") or {}
    for name, c in out.items():
        missing = [f for f in FIELDS if not str((c or {}).get(f) or "").strip()]
        if missing:
            raise ValueError(f"impact_classes.yaml: {name} is missing {', '.join(missing)}")
        if c["impact"] not in IMPACTS:
            raise ValueError(f"impact_classes.yaml: {name} impact {c['impact']!r} is not one of {IMPACTS}")
    return out


def impact_of(consequence: str | None, where: str = "", path: Path = TABLE) -> str:
    """'High' | 'Medium' | 'Low' for a class; ValueError for a missing or unknown class."""
    table = classes(path)
    if not consequence:
        raise ValueError(f"{where}: no consequence class (see lakewatch/impact_classes.yaml)")
    if consequence not in table:
        raise ValueError(f"{where}: unknown consequence class {consequence!r}; known: {', '.join(sorted(table))}")
    return table[consequence]["impact"]
