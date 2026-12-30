"""repeat: N with {i} in a request_params value numbers each copy, so one fixture row stands for N distinct objects."""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import try_fixtures as T  # noqa: E402

ANCHOR = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_index_placeholder_numbers_each_copy():
    sql = T.row_sql({"t": -5, "action_name": "filesGet", "request_params": {"path": "/S/f-{i}"}, "repeat": 3}, ANCHOR)
    assert "replace('/S/f-{i}', '{i}', lpad(CAST(id AS STRING), 3, '0'))" in sql
    assert sql.endswith("FROM range(3)")


def test_placeholder_is_literal_without_repeat():
    sql = T.row_sql({"t": -5, "action_name": "filesGet", "request_params": {"path": "/S/f-{i}"}}, ANCHOR)
    assert "'/S/f-{i}'" in sql and "lpad" not in sql
