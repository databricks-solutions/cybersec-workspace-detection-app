# /// script
# requires-python = ">=3.10"
# dependencies = ["databricks-sdk>=0.40", "pyyaml>=6"]
# ///
"""Deploy the Lakewatch rules in lakewatch/rules/*.yaml to a Lakewatch environment.

    uv run lakewatch/deploy.py --profile <cli-profile> --catalog <lakewatch catalog> \\
        --schema detection --warehouse-id <id> [--run-as <sp-application-id>] \\
        [--enable | --disable] [--only NAME,...] [--prune | --prune-delete] [--dry-run] [--force] \\
        [--name-prefix test_] [--allowlist-table <catalog.schema.table>] \\
        [--report] [--budget N] [--scorecard-table <catalog.schema.table>]

Each rule file is rendered ({{catalog}}, {{schema}}, {{warehouse_id}}, {{audit_table}}, {{allowlist_table}},
{{runner_principal}}), checked with
the rules API dry run (rules:validateRule, which also runs the SQL on the warehouse), then created,
or updated when its content changed. Deploy is idempotent and safe to re-run:

- Every deployed rule carries two annotations: managed_by=cybersec-workspace-detection-app and
  content_hash (a hash of the rendered rule without its enabled state or run-as). A rule whose hash matches
  is skipped.
- An update sends an explicit update_mask with only the top-level fields this repository owns.
  Fields an analyst sets in the Lakewatch UI (suppress_until_time, run_as_principal) are not in the
  mask, and the rule keeps its current enabled state unless --enable/--disable is given.
- A rule changed outside this repository since the last deploy (for example edited in the Lakewatch UI) is
  reported as "edited" and left alone, so a deploy never erases a customer's change. --force overwrites it.
  Tune rules through the allow-list table instead: every rule drops findings that match a row in it, and
  deploy creates it (default <catalog>.<schema>.cwd_allowlist) if it is missing.
- {{runner_principal}} is the identity the rules run as (--run-as, else the rule's current run-as, else you).
  Rules that read command or query text exclude the rule runner's own detection SQL only for that identity.
- --prune disables rules in the schema that carry managed_by=cybersec-workspace-detection-app but no
  longer have a file here. Disabling keeps the rule's alerts and history. --prune-delete deletes
  those rules instead; deleting a Lakewatch rule also deletes its alerts. Rules this script did not
  create are never touched.

New rules are created DISABLED unless --enable is given: calibrate first (lakewatch/tools/calibrate.py writes
the scorecard that --report and --budget read; see SETUP.md).

- --report prints the calibration scorecard joined to the rules (severity, alerts per week, top source, coverage,
  measured_on). It only reads: no rule is created, updated or enabled, and the Lakewatch API is not called.
- --budget N (alerts per week) chooses which rules --enable turns on: tier first (tier_of, once tiers ship),
  then impact High > Medium > Low, then fewest expected alerts. Rules are taken in that order until the next one
  would go over N. Rules with incomplete coverage (below 0.8) or no scorecard row are skipped, never enabled.
  Rules outside the plan are left in their current state, so an analyst's own enablement is never reverted.
  Without --enable, --budget only prints the plan.
- --enable warns about every rule it turns on that has no calibration row.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
RULES_DIR = HERE / "rules"
BASE = "/api/2.0/lakewatch"
MANAGED_BY = "cybersec-workspace-detection-app"
IDENTITY = ("catalog_name", "schema_name", "rule_name")
# Top-level fields the repository owns. An update keeps the rule's current schedule.enabled unless
# --enable/--disable is given, so masking the whole schedule never flips an analyst's choice.
OWNED = ("description", "severity", "category", "fidelity", "objective", "mitre", "deduplication",
         "deduplication_time_window", "schedule", "timerange", "batch", "output", "annotations",
         "runbook", "references")


def quote_table(name: str) -> str:
    return ".".join(f"`{p.strip('`')}`" for p in name.split("."))


EMPTY_ALLOWLIST = ("(SELECT CAST(NULL AS STRING) AS rule, CAST(NULL AS STRING) AS principal, "
                   "CAST(NULL AS STRING) AS src_ip, CAST(NULL AS TIMESTAMP) AS expires_at WHERE 1 = 0)")
ALLOWLIST_DDL = (
    "CREATE TABLE IF NOT EXISTS {table} ("
    "rule STRING COMMENT 'Rule name without any name prefix, or * for every rule', "
    "principal STRING COMMENT 'Actor to exclude: email or service principal application ID. NULL matches any', "
    "src_ip STRING COMMENT 'Source IP to exclude. NULL matches any (set principal or src_ip, or both)', "
    "reason STRING COMMENT 'Why this activity is expected', "
    "added_by STRING, "
    "expires_at TIMESTAMP COMMENT 'Stop excluding after this time. NULL = no expiry') "
    "COMMENT 'Allow-list for the cybersec-workspace-detection-app Lakewatch rules. Tune here, not in rule SQL, "
    "so rule updates keep your exclusions.'")


def render(path: Path, catalog: str, schema: str, warehouse_id: str, audit_table: str,
           allowlist_table: str = "", runner_principal: str = "") -> dict:
    values = {"catalog": catalog, "schema": schema, "warehouse_id": warehouse_id,
              "audit_table": quote_table(audit_table),
              "allowlist_table": quote_table(allowlist_table) if allowlist_table else EMPTY_ALLOWLIST,
              "runner_principal": runner_principal.replace("'", "''")}
    text = re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: values[m.group(1)], path.read_text())
    return yaml.safe_load(text)


def content_hash(rule: dict) -> str:
    # run_as_principal is left out so a deploy with or without --run-as hashes the same rule the same.
    body = {k: v for k, v in rule.items() if k not in ("annotations", "run_as_principal")}
    body["schedule"] = {k: v for k, v in (rule.get("schedule") or {}).items() if k != "enabled"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]


def with_annotations(rule: dict) -> dict:
    ann = {**(rule.get("annotations") or {}), "managed_by": MANAGED_BY, "content_hash": content_hash(rule)}
    return {**rule, "annotations": ann}


def repo_annotations(rule: dict) -> dict:
    """The annotations the repository sets (e.g. consequence), without the ones deploy adds. content_hash leaves
    annotations out, so an annotation-only change is caught here instead of being reported as unchanged."""
    return {k: v for k, v in (rule.get("annotations") or {}).items() if k not in ("managed_by", "content_hash")}


def list_rules(api, catalog: str) -> list[dict]:
    out, token = [], None
    while True:
        query = {"catalog_name": catalog, "page_size": 100, **({"page_token": token} if token else {})}
        page = api.do("GET", f"{BASE}/rules", query=query) or {}
        out += page.get("rules", [])
        token = page.get("next_page_token")
        if not token:
            return out


def mask_for(rule: dict) -> list[str]:
    return [f for f in OWNED if f in rule]


def edited_outside(found: dict) -> bool:
    """True when a deployed rule no longer matches the content hash this script stored on it."""
    stored = (found.get("annotations") or {}).get("content_hash")
    current = content_hash({k: v for k, v in found.items() if k in IDENTITY or k in OWNED})
    return stored is None or stored != current


def run_sql(w, warehouse_id: str, statement: str) -> str | None:
    """Run one statement on the warehouse; return an error message, or None on success."""
    from databricks.sdk.service.sql import StatementState

    res = w.statement_execution.execute_statement(statement=statement, warehouse_id=warehouse_id, wait_timeout="50s")
    while res.status.state in (StatementState.PENDING, StatementState.RUNNING):
        res = w.statement_execution.get_statement(res.statement_id)
    if res.status.state == StatementState.SUCCEEDED:
        return None
    return res.status.error.message if res.status.error else str(res.status.state)


SCORECARD = "cwd_rule_scorecard"
MIN_COVERAGE = 0.8
TIER_RANK = {"A": 0, "B": 1, "C": 2, "D": 3}
IMPACT_RANK = {"High": 0, "Medium": 1, "Low": 2}
NUMERIC = {"coverage", "median_daily_alerts", "p90_daily_alerts", "alerts_per_week", "alerts_per_week_p90",
           "median_daily_raw_rows", "top_source_share"}


def tier_of(rule: dict) -> str | None:
    """Fidelity tier A-D of a rule (A is best). Hook for the tiers change: tiers are not published yet, so this
    returns None and the budget ranks every rule the same on tier."""
    return None


def scorecard_from_rows(columns: list[str], rows: list[list]) -> dict[str, dict]:
    """Latest scorecard row per rule, as {rule_name: {column: value}} with numbers converted."""
    out: dict[str, dict] = {}
    for row in rows:
        rec = {c: v for c, v in zip(columns, row) if c != "_rn"}
        for c in NUMERIC:
            if c in rec and rec[c] is not None:
                rec[c] = float(rec[c])
        if rec.get("days_completed") is not None:
            rec["days_completed"] = int(rec["days_completed"])
        out[rec["rule_name"]] = rec
    return out


class Plan:
    """What --budget would enable, skip and leave over. A plain class: the tests load this file by path."""

    def __init__(self, enable: list[str], skipped: list[tuple[str, str]], over: list[str], used: float,
                 budget: float):
        self.enable, self.skipped, self.over, self.used, self.budget = enable, skipped, over, used, budget


def plan_budget(rules: dict[str, dict], scorecard: dict[str, dict], budget: float, tier=tier_of) -> Plan:
    """Choose the rules to enable within `budget` alerts per week. `rules` maps rule name to its YAML."""
    skipped, cands = [], []
    for name in sorted(rules):
        sc = scorecard.get(name)
        if sc is None:
            skipped.append((name, "no scorecard row (run calibrate.py)"))
        elif sc.get("coverage") is None or sc["coverage"] < MIN_COVERAGE:
            cov = sc.get("coverage")
            skipped.append((name, f"incomplete coverage ({'unknown' if cov is None else f'{cov:.0%}'})"))
        elif sc.get("alerts_per_week") is None:
            skipped.append((name, "no completed windows"))
        else:
            t = tier(rules[name])
            cands.append((TIER_RANK.get(t, len(TIER_RANK)),
                          IMPACT_RANK.get(rules[name].get("severity"), len(IMPACT_RANK)),
                          sc["alerts_per_week"], name))
    cands.sort()
    enable, over, used = [], [], 0.0
    for i, (_, _, per_week, name) in enumerate(cands):
        if used + per_week > budget:
            over = [c[3] for c in cands[i:]]
            break
        enable.append(name)
        used += per_week
    return Plan(enable=enable, skipped=skipped, over=over, used=used, budget=budget)


def plan_lines(plan: Plan) -> list[str]:
    lines = [f"Budget {plan.budget:g} alerts/week: {len(plan.enable)} rule(s) enabled, {plan.used:.1f} expected."]
    lines += [f"  enable  {n}" for n in plan.enable]
    lines += [f"  skip    {n}: {why}" for n, why in plan.skipped]
    if plan.over:
        lines.append(f"  over    {len(plan.over)} rule(s) would exceed the budget; the first of them stops the plan: "
                     f"{plan.over[0]}")
    return lines


def unscored(names: list[str], scorecard: dict[str, dict]) -> list[str]:
    return [n for n in names if n not in scorecard]


def report_lines(rules: dict[str, dict], scorecard: dict[str, dict]) -> list[str]:
    def fmt(x, spec=".1f"):
        return "—" if x is None else format(x, spec)

    head = f"{'rule':52} {'impact':9} {'alerts/wk':>9} {'p90/wk':>8} {'top source':>14} {'coverage':>8}  measured_on"
    lines = [head]
    for name in sorted(rules):
        sc = scorecard.get(name)
        impact = rules[name].get("severity", "—")
        if sc is None:
            lines.append(f"{name:52} {impact:9} {'no scorecard row':>9}")
            continue
        share = sc.get("top_source_share")
        top = "—" if share is None else f"{share:.0%} {sc.get('top_source_kind') or ''}".rstrip()
        cov = sc.get("coverage")
        lines.append(f"{name:52} {impact:9} {fmt(sc.get('alerts_per_week')):>9} "
                     f"{fmt(sc.get('alerts_per_week_p90')):>8} {top:>14} "
                     f"{'—' if cov is None else f'{cov:.0%}':>8}  {sc.get('measured_on') or '—'}")
    lines.append("Limit: calibration measures noise on this environment's own audit log. It cannot prove the "
                 "environment is clean, and nothing is suppressed by it.")
    return lines


def select_rows(w, warehouse_id: str, statement: str) -> tuple[list[str], list[list]]:
    """Run a read-only SELECT. Raises RuntimeError when the statement fails."""
    from databricks.sdk.service.sql import StatementState

    res = w.statement_execution.execute_statement(statement=statement, warehouse_id=warehouse_id, wait_timeout="50s")
    while res.status.state in (StatementState.PENDING, StatementState.RUNNING):
        res = w.statement_execution.get_statement(res.statement_id)
    if res.status.state != StatementState.SUCCEEDED:
        raise RuntimeError(res.status.error.message if res.status.error else str(res.status.state))
    cols = [c.name for c in res.manifest.schema.columns] if res.manifest and res.manifest.schema else []
    return cols, list(res.result.data_array or []) if res.result else []


def load_scorecard(w, warehouse_id: str, table: str) -> dict[str, dict] | None:
    """Latest calibration row per rule, or None when the scorecard table does not exist."""
    if not w.tables.exists(table).table_exists:
        return None
    sql = (f"SELECT * FROM (SELECT *, row_number() OVER (PARTITION BY rule_name ORDER BY measured_on DESC) AS _rn "
           f"FROM {quote_table(table)}) WHERE _rn = 1")
    cols, rows = select_rows(w, warehouse_id, sql)
    return scorecard_from_rows(cols, rows)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", required=True, help="Databricks CLI profile of the Lakewatch workspace")
    ap.add_argument("--catalog", required=True, help="The Lakewatch environment's Unity Catalog catalog")
    ap.add_argument("--schema", default="detection", help="Schema (Lakewatch folder) for the rules")
    ap.add_argument("--warehouse-id", required=True, help="SQL warehouse the rules run on")
    ap.add_argument("--audit-table", default="system.access.audit",
                    help="Table the rules read (default system.access.audit)")
    state = ap.add_mutually_exclusive_group()
    state.add_argument("--enable", action="store_true", help="enable the deployed rules")
    state.add_argument("--disable", action="store_true", help="disable the deployed rules")
    ap.add_argument("--only", default="", help="comma-separated rule names (default: all files)")
    prune = ap.add_mutually_exclusive_group()
    prune.add_argument("--prune", action="store_true",
                       help=f"disable {MANAGED_BY} rules that have no file here (keeps their alerts)")
    prune.add_argument("--prune-delete", action="store_true",
                       help=f"delete {MANAGED_BY} rules that have no file here (also deletes their alerts)")
    ap.add_argument("--dry-run", action="store_true", help="validate only; create, update and delete nothing")
    ap.add_argument("--force", action="store_true",
                    help="also overwrite rules that were changed outside this repository since the last deploy")
    ap.add_argument("--allowlist-table", default="",
                    help="allow-list table the rules read (default <catalog>.<schema>.cwd_allowlist)")
    ap.add_argument("--run-as", default="",
                    help="run the rules as this service principal (application ID); see SETUP.md step 7")
    ap.add_argument("--name-prefix", default="",
                    help="prefix every rule name, e.g. test_ to trial the rules next to deployed ones")
    ap.add_argument("--report", action="store_true",
                    help="print the calibration scorecard joined to the rules, then exit (changes nothing)")
    ap.add_argument("--budget", type=float, default=None, metavar="N",
                    help="alerts per week the team can triage; with --enable, enable only the rules that fit")
    ap.add_argument("--scorecard-table", default="",
                    help="calibration scorecard (default <catalog>.<schema>.cwd_rule_scorecard)")
    a = ap.parse_args()
    if a.budget is not None and (a.budget < 0 or a.disable):
        ap.error("--budget takes a number >= 0 and cannot be combined with --disable")

    from databricks.sdk import WorkspaceClient

    w = WorkspaceClient(profile=a.profile)
    api = w.api_client
    allowlist = a.allowlist_table or f"{a.catalog}.{a.schema}.cwd_allowlist"
    scorecard_name = a.scorecard_table or f"{a.catalog}.{a.schema}.{SCORECARD}"
    only = {x.strip() for x in a.only.split(",") if x.strip()}
    files = sorted(p for p in RULES_DIR.glob("*.yaml") if not only or p.stem in only)
    if only - {p.stem for p in files}:
        print(f"unknown rule(s): {sorted(only - {p.stem for p in files})}", file=sys.stderr)
        return 2
    scorecard = None
    if a.report or a.budget is not None or a.enable:
        scorecard = load_scorecard(w, a.warehouse_id, scorecard_name)
    if a.report:
        rules = {p.stem: yaml.safe_load(p.read_text()) for p in files}
        if scorecard is None:
            print(f"no calibration scorecard at {scorecard_name}; run lakewatch/tools/calibrate.py --write first",
                  file=sys.stderr)
            return 1
        print("\n".join(report_lines(rules, scorecard)))
        if a.budget is not None:
            print("\n".join(plan_lines(plan_budget(rules, scorecard, a.budget, tier_of))))
        return 0
    plan = None
    if a.budget is not None:
        plan = plan_budget({p.stem: yaml.safe_load(p.read_text()) for p in files}, scorecard or {}, a.budget, tier_of)
        print("\n".join(plan_lines(plan)))
    if a.enable and plan is None:
        if scorecard is None:
            print(f"warning   no calibration scorecard at {scorecard_name}: enabling without calibration. "
                  "Run lakewatch/tools/calibrate.py --write first.", file=sys.stderr)
        else:
            for name in unscored([p.stem for p in files], scorecard):
                print(f"warning   {name}: no calibration row; enabling without calibration", file=sys.stderr)
    existing = {(r.get("schema_name"), r.get("rule_name")): r for r in list_rules(api, a.catalog)}
    set_enabled = a.enable or a.disable

    def target_state(stem: str) -> bool | None:
        """True/False to set the enabled state, None to leave the rule's current state alone."""
        if plan is not None and a.enable:
            return True if stem in plan.enable else None
        return bool(a.enable) if set_enabled else None

    counts = {"created": 0, "updated": 0, "unchanged": 0, "edited": 0, "pruned": 0, "failed": 0}

    table_ok = w.tables.exists(allowlist).table_exists
    if not table_ok and not a.dry_run:
        err = run_sql(w, a.warehouse_id, ALLOWLIST_DDL.format(table=quote_table(allowlist)))
        if err:
            print(f"cannot create the allow-list table {allowlist}: {err[:300]}", file=sys.stderr)
            return 1
        table_ok = True
        print(f"created   allow-list table {allowlist}")
    elif not table_ok:
        print(f"note      allow-list table {allowlist} does not exist yet; a real run creates it (dry run "
              "validates against an empty allow-list)")
    if table_ok and a.run_as and not a.dry_run:
        err = run_sql(w, a.warehouse_id, f"GRANT SELECT ON TABLE {quote_table(allowlist)} TO `{a.run_as}`")
        if err:
            print(f"warning   could not grant SELECT on {allowlist} to {a.run_as}: {err[:200]}", file=sys.stderr)
    me = None

    for path in files:
        found = existing.get((a.schema, a.name_prefix + path.stem))
        runner = a.run_as or (found or {}).get("run_as_principal") or ""
        if not runner:
            me = me or w.current_user.me().user_name
            runner = me
        rule = render(path, a.catalog, a.schema, a.warehouse_id, a.audit_table,
                      allowlist if table_ok else "", runner)
        rule["rule_name"] = a.name_prefix + rule["rule_name"]
        if a.run_as:
            rule["run_as_principal"] = a.run_as
        rule = with_annotations(rule)
        target = target_state(path.stem)
        if target is not None:
            rule["schedule"] = {**rule["schedule"], "enabled": target}
        try:
            if found is None:
                api.do("POST", f"{BASE}/rules:validateRule", body={"rule": rule, "warehouse": a.warehouse_id})
                if not a.dry_run:
                    api.do("POST", f"{BASE}/rules", body=rule)
                counts["created"] += 1
                print(f"created   {rule['rule_name']}" + (" (dry run)" if a.dry_run else ""))
                continue
            if (found.get("annotations") or {}).get("managed_by") not in (None, MANAGED_BY):
                print(f"skipped   {rule['rule_name']}: managed by {found['annotations']['managed_by']}")
                continue
            if edited_outside(found) and not a.force:
                counts["edited"] += 1
                print(f"edited    {rule['rule_name']}: changed outside this repository since the last deploy; "
                      "left as is (--force overwrites it)")
                continue
            same = ((found.get("annotations") or {}).get("content_hash") == rule["annotations"]["content_hash"]
                    and repo_annotations(found) == repo_annotations(rule))
            same_state = target is None or bool((found.get("schedule") or {}).get("enabled")) == target
            if same and same_state:
                counts["unchanged"] += 1
                print(f"unchanged {rule['rule_name']}")
                continue
            if target is None:  # keep the state the rule has now
                rule["schedule"] = {**rule["schedule"], "enabled": bool((found.get("schedule") or {}).get("enabled"))}
            mask = ",".join(mask_for(rule) + (["run_as_principal"] if a.run_as else []))
            fields = {k: v for k, v in rule.items() if k not in IDENTITY}
            api.do("POST", f"{BASE}/rules:validateRule",
                   body={"rule": {**rule, "name": found["name"]}, "warehouse": a.warehouse_id, "update_mask": mask})
            if not a.dry_run:
                api.do("PATCH", f"{BASE}/{found['name']}", query={"update_mask": mask}, body=fields)
            counts["updated"] += 1
            print(f"updated   {rule['rule_name']}" + (" (dry run)" if a.dry_run else ""))
        except Exception as ex:  # report every rule, then fail at the end
            counts["failed"] += 1
            print(f"FAILED    {rule['rule_name']}: {str(ex)[:500]}", file=sys.stderr)

    if a.prune or a.prune_delete:
        names = {a.name_prefix + p.stem for p in RULES_DIR.glob("*.yaml")}
        for (schema, name), r in existing.items():
            if not (schema == a.schema and name.startswith(a.name_prefix) and name not in names
                    and (r.get("annotations") or {}).get("managed_by") == MANAGED_BY):
                continue
            enabled = bool((r.get("schedule") or {}).get("enabled"))
            if a.prune and not enabled:
                print(f"orphaned  {name} (already disabled)")
                continue
            try:
                if not a.dry_run:
                    if a.prune_delete:
                        api.do("DELETE", f"{BASE}/{r['name']}")
                    else:
                        api.do("PATCH", f"{BASE}/{r['name']}", query={"update_mask": "schedule"},
                               body={"schedule": {**(r.get("schedule") or {}), "enabled": False}})
                counts["pruned"] += 1
                verb = "deleted " if a.prune_delete else "disabled"
                print(f"{verb}  {name}" + (" (dry run)" if a.dry_run else ""))
            except Exception as ex:
                counts["failed"] += 1
                print(f"FAILED    {name}: {str(ex)[:500]}", file=sys.stderr)

    print(" ".join(f"{k}={v}" for k, v in counts.items()))
    return 1 if counts["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
