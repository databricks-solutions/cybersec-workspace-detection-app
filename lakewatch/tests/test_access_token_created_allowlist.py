"""Static check: the source-IP allow-list in access_token_created matches only the exact address.

An unanchored, unescaped "52.9.53.2" pattern also matched 52.9.53.20 and 152.9.53.2, which silently
exempted other addresses from the detection. The address itself is not customer data and is kept.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

NOTEBOOK = Path(__file__).resolve().parents[2] / "base/detections/behavioral/access_token_created.py"


def _allowlist_regex() -> str:
    tree = ast.parse(NOTEBOOK.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "known_src_ips" for t in node.targets):
            return "|".join(ast.literal_eval(node.value))
    raise AssertionError("known_src_ips assignment not found")


def test_source_allowlist_matches_only_the_exact_address():
    pattern = _allowlist_regex()
    assert re.search(pattern, "52.9.53.2")
    for other in ["52.9.53.20", "152.9.53.2", "52.9.53.2.5", "52.9.53.22", "52x9x53x2"]:
        assert not re.search(pattern, other), f"allow-list matches {other}"
