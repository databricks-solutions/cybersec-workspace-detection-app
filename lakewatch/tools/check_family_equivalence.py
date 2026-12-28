# /// script
# requires-python = ">=3.10"
# dependencies = ["databricks-sdk>=0.40", "pyyaml>=6"]
# ///
"""Check that each attack-family rule and its generated Genie Agent function return the same rows.

    uv run lakewatch/tools/check_family_equivalence.py --profile <p> --warehouse-id <id> [--only NAME,...]
        [--real-windows N] [--step-hours H]

For each lakewatch/rules/cwdf_*.yaml, one statement runs the rule (allow-list empty) and its function
(build_family_assets.function_body, window = one Lakewatch run) over the same input and counts rows that
only one side returns (EXCEPT ALL over to_json of each row):

  - fixtures: the rule's tests/fixtures/<rule>.yaml rows, run at the fixture anchor (ids made deterministic)
  - --real-windows N: N windows on the real tables, ending at the current hour and every --step-hours before

Read-only: nothing is created or written. The runner-marker exclusion is compared as the same identity on both
sides: the rule's '{{runner_principal}}' and the function's current_user() are both replaced by one identity
expression, so a divergence in either form (for example a generator that drops the identity condition) shows up
as rows only one side returns. Real windows use current_user() itself (the warehouse user). Fixture windows use
the fixture's runner name as a literal, so a fixture row from that runner is skipped on both sides and a row
from anyone else is not.
"""
from __future__ import annotations

import argparse
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_family_assets as B  # noqa: E402
import try_fixtures as TF  # noqa: E402

TABLES = {"system.access.audit": "fixture_audit", "system.query.history": "fixture_query_history",
          "system.serving.endpoint_usage": "fixture_endpoint_usage",
          "system.access.table_lineage": "fixture_table_lineage",
          "system.access.inbound_network": "fixture_inbound_network"}
EMPTY_ALLOWLIST = TF.allowlist_sql([])


def _deterministic(sql: str, tag: str, repeat: bool) -> str:
    n = 0

    def sub(_m):
        nonlocal n
        n += 1
        return f"md5(concat('{tag}-{n}-', CAST({'id' if repeat else 0} AS STRING)))"
    return re.sub(r"uuid\(\)", sub, sql)


def fixture_ctes(fixture: dict, anchor: datetime) -> tuple[list[str], set[str]]:
    rows = fixture.get("rows") or [{"action_name": "none", "t": -99999}]
    audit = " UNION ALL ".join(_deterministic(TF.row_sql(r, anchor), f"a{i}", bool(r.get("repeat")))
                               for i, r in enumerate(rows))
    ctes, present = [f"fixture_audit AS ({audit})"], {"system.access.audit"}
    for key, fn, table in (("serving_rows", TF.serving_row_sql, "system.serving.endpoint_usage"),
                           ("lineage_rows", TF.lineage_row_sql, "system.access.table_lineage"),
                           ("inbound_rows", TF.inbound_row_sql, "system.access.inbound_network"),
                           ("query_rows", TF.query_row_sql, "system.query.history")):
        if fixture.get(key):
            body = " UNION ALL ".join(_deterministic(fn(r, anchor), f"{key}{i}", False)
                                      for i, r in enumerate(fixture[key]))
            ctes.append(f"{TABLES[table]} AS ({body})")
            present.add(table)
    return ctes, present


def rule_query(rule: dict, anchor: datetime, tables: dict[str, str], identity: str) -> str:
    q = rule["batch"]["sql"]["query"].replace(B.RUNNER_LITERAL, identity)
    if "runner_principal" in q:
        raise ValueError(f"{rule['rule_name']}: unreplaced runner_principal in the rule query")
    q = q.replace("{{audit_table}}", tables.get("system.access.audit", "system.access.audit"))
    q = q.replace("{{allowlist_table}}", "empty_allowlist")
    q = B.sub_tables(q, tables)
    window = TF.dur(rule["schedule"]["at_least_every"]) + TF.dur(rule["timerange"]["extend_lookback"])
    return TF.rewrite(q, anchor, window).strip().rstrip(";")


def genie_query(rule: dict, anchor: datetime, tables: dict[str, str], identity: str) -> str:
    w = timedelta(minutes=B.window_minutes(rule))
    q = B.function_body(rule).replace(B.INVOKER, identity)
    q = re.sub(r"\bwindow_start\b", TF.ts(anchor - w), q)
    q = re.sub(r"\bwindow_end\b", TF.ts(anchor), q)
    return B.sub_tables(q, tables)


def statement(rule: dict, anchor: datetime, ctes: list[str], tables: dict[str, str], identity: str) -> str:
    parts = ctes + [f"empty_allowlist AS ({EMPTY_ALLOWLIST})",
                    f"r AS (SELECT to_json(struct(*)) AS j FROM (\n{rule_query(rule, anchor, tables, identity)}\n) AS x)",
                    f"g AS (SELECT to_json(struct(*)) AS j FROM (\n{genie_query(rule, anchor, tables, identity)}\n) AS y)"]
    return ("WITH " + ",\n".join(parts) +
            "\nSELECT (SELECT count(*) FROM r) AS rule_rows, (SELECT count(*) FROM g) AS genie_rows,"
            " (SELECT count(*) FROM (SELECT j FROM r EXCEPT ALL SELECT j FROM g)) AS rule_only,"
            " (SELECT count(*) FROM (SELECT j FROM g EXCEPT ALL SELECT j FROM r)) AS genie_only")


def run(w, warehouse_id: str, sql: str) -> list:
    from databricks.sdk.service.sql import StatementState
    res = w.statement_execution.execute_statement(statement=sql, warehouse_id=warehouse_id, wait_timeout="50s")
    while res.status.state in (StatementState.PENDING, StatementState.RUNNING):
        res = w.statement_execution.get_statement(res.statement_id)
    if res.status.state != StatementState.SUCCEEDED:
        raise RuntimeError(res.status.error.message[:600] if res.status.error else str(res.status.state))
    return [int(x) for x in res.result.data_array[0]]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--warehouse-id", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--real-windows", type=int, default=0)
    ap.add_argument("--step-hours", type=int, default=24)
    a = ap.parse_args()
    from databricks.sdk import WorkspaceClient

    w = WorkspaceClient(profile=a.profile)
    only = {x.strip() for x in a.only.split(",") if x.strip()}
    rules = [r for r in B.load_rules() if not only or r["rule_name"] in only]
    failed = 0
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    for rule in rules:
        name = rule["rule_name"]
        checks = []
        fx = TF.FIXTURES / f"{name}.yaml"
        if fx.is_file():
            fixture = yaml.safe_load(fx.read_text())
            ctes, present = fixture_ctes(fixture, TF.ANCHOR)
            identity = "'" + TF.RUNNER + "'"  # the fixture's runner, as a literal, on both sides
            checks.append(("fixture", statement(rule, TF.ANCHOR, ctes, {t: TABLES[t] for t in present}, identity)))
        for k in range(a.real_windows):
            anchor = now - timedelta(hours=k * a.step_hours)
            checks.append((f"real@{anchor:%m-%d %H:00}",
                           statement(rule, anchor, [], {}, B.INVOKER)))  # the warehouse user, on both sides
        for label, sql in checks:
            try:
                rr, gr, ro, go = run(w, a.warehouse_id, sql)
            except RuntimeError as e:
                failed += 1
                print(f"ERROR {name} {label}: {e}")
                continue
            ok = ro == 0 and go == 0
            failed += 0 if ok else 1
            print(f"{'PASS ' if ok else 'FAIL '} {name:45} {label:16} rule={rr} genie={gr}"
                  + ("" if ok else f" rule_only={ro} genie_only={go}"), flush=True)
    print(f"{'all equal' if not failed else f'{failed} check(s) differ or failed'}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
