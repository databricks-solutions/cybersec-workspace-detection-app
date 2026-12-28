# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml>=6", "databricks-sdk>=0.40"]
# ///
"""Generate the notebook and Genie Agent versions of the attack-family rules (lakewatch/rules/cwdf_*.yaml).

The cwdf_* rule is the source of truth for its detection, the reverse of build_rules.py (where the Genie
function is the source of the cwda_* rule). From each rule this writes:

  - genie-agent/functions/05_attack_families.sql   one detect_<name>(window_start, window_end) per rule
  - base/detections/<behavioral|event-based>/<name>.py   a notebook that runs the same SQL
  - the rule's example entry in genie-agent/agent/serialized_space.template.json

Change a rule, run this script, and the other two follow. lakewatch/tests/test_rules.py fails when a
generated file is out of date.

Transform of the rule query into the function body:
  - the allow-list step at the end becomes `SELECT * FROM findings` (the agent and notebooks have no
    allow-list table)
  - a principal allow-list step applied to the events before aggregation sits between a
    `-- allow-list-begin` line and a `-- allow-list-end` line; the block is removed (the same reason)
  - `IN_TIMERANGE(x)` -> `(x >= window_start AND x < window_end)`, the run window, half-open like Lakewatch
  - `TIMERANGE_NOW()` -> `window_end`, and `TIMERANGE_NOW() - INTERVAL k` -> `window_start - INTERVAL (k - W)`
    where W is the rule's run window (schedule + extend_lookback). History windows therefore end before
    window_start for a window of any length, and a window of exactly W gives the rule's own result.
  - `{{audit_table}}` -> system.access.audit
  - `'{{runner_principal}}'` -> `current_user()`: a marker exclusion stays scoped to one identity. The rule
    skips its own runner's SQL (its run-as principal). The function and notebook skip SQL run by whoever invokes
    them (current_user(): the analyst who asks the agent, or the notebook runner), which is where the same
    marker text from the function's own run appears. The identity condition is never dropped, so a marker in a
    comment does not hide an attacker's statement. build_rules.py maps current_user() back for cwda_* rules.

The parameters are window_start / window_end, not start_time / end_time: system.query.history has a
start_time column that parameter substitution would rewrite.

RETURNS TABLE types come from lakewatch/tools/family_columns.json. Refresh it after a rule's output columns
change (read-only DESCRIBE QUERY on a warehouse):

    uv run lakewatch/tools/build_family_assets.py --refresh-columns --profile <p> --warehouse-id <id>

Usage (from the repository root):
    uv run lakewatch/tools/build_family_assets.py            # write the generated files
    uv run lakewatch/tools/build_family_assets.py --check    # exit 1 if a file is out of date
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "lakewatch" / "rules"
FUNCTIONS_SQL = ROOT / "genie-agent" / "functions" / "05_attack_families.sql"
TEMPLATE = ROOT / "genie-agent" / "agent" / "serialized_space.template.json"
COLUMNS = Path(__file__).resolve().parent / "family_columns.json"
DETECTIONS = ROOT / "base" / "detections"
PREFIX = "cwdf_"

TABLE_VARS = {"system.access.audit": "audit", "system.query.history": "query_history",
              "system.serving.endpoint_usage": "endpoint_usage", "system.access.table_lineage": "table_lineage",
              "system.access.inbound_network": "inbound_network"}
NOTEBOOK_DIR = {"Behavioral": "behavioral", "Static Signature": "event-based"}
FIDELITY = {"FIDELITY_HIGH": "high", "FIDELITY_MEDIUM": "medium", "FIDELITY_INVESTIGATIVE": "low"}

# What an analyst would type: the agent matches a question against this text.
USE_FOR = {
    "anomalous_credential_minting": "new PAT created from a new IP, service principal minted its own token, token with no expiry, long-lived token created, OAuth secret created, suspicious token creation, credential minting",
    "api_cluster_privileged_or_ephemeral": "cluster created over the API with an instance profile, cluster with no isolation, storage keys in cluster config, cluster created and deleted quickly, ephemeral cluster, privileged cluster",
    "audit_log_self_read": "who started reading the audit log, attacker reading system.access.audit, first read of audit logs, reconnaissance of logging",
    "command_execution_api_public_ip": "remote command execution, Command Execution API from a public IP, commands run over the API, new IP running commands",
    "compute_serving_resource_abuse": "GPU cluster created, cryptomining, resource abuse, model serving abuse, serving requests spike, first GPU endpoint",
    "credential_new_network_and_client": "token used from a new network, PAT used from a new client, stolen token, credential used from an unusual place, OAuth secret used from new IP",
    "credential_pivot_same_source": "credential pivot, token used from the IP that read secrets, revoked token still used, attacker switched credentials, harvested credentials used",
    "denied_privileged_action_burst": "many permission denied errors, refused admin actions, privilege escalation attempts, self-grant attempt, failed creates across workspaces",
    "discovery_breadth_or_novel_actions": "discovery activity, reconnaissance, user enumerating many services, new kinds of actions, account survey",
    "dormant_credential_reactivation": "dormant token used again, idle service principal reactivated, old PAT came back, stale credential use",
    "foreign_catalog_federation_abuse": "Lakehouse Federation abuse, foreign catalog created and deleted, federated query of credentials, first foreign catalog",
    "identity_provisioning_anomaly": "user provisioned outside SCIM, auto-provisioned user, new admin created by an API client, account re-enabled, identity created from a new IP",
    "offensive_code_in_commands": "instance metadata credential theft, reverse shell in a notebook, socket in a command, secret redaction bypass, offensive code, malicious notebook command",
    "one_new_ip_many_principals": "one IP used by many users, shared attacker IP, password spray success, new IP reaching many workspaces",
    "refused_auth_spray": "failed logins across workspaces, token spray, IP access list denials from one source, brute force then success",
    "run_output_and_query_history_harvest": "query history harvesting, job run output read in bulk, reading other users queries, run output scraping",
    "secret_bulk_read_burst": "bulk secret reads, secrets read in one hour, secret exfiltration, secrets read from outside Databricks",
    "secret_scope_enumeration": "secret scope enumeration, listing secrets across scopes, secret ACL listing, first time listing secrets",
    "sql_burst_new_client_or_volume": "SQL from a new client, unusual query volume, bulk data dump by SQL, rows read spike, hash sharded reads",
    "sql_credential_hunting": "searching tables for passwords, information_schema credential search, SELECT of credential columns, read_files grep for keys, secret() calls in SQL",
    "staged_code_one_time_run": "code uploaded and run once, one-time job run, create and run job then delete, staged payload, run output fetched",
    "suspicious_client_user_agent": "browser on a PAT login, curl minting OAuth tokens, offensive tool user agent, unusual client for a credential",
    "temp_credential_vending_new_source": "temporary credentials vended, presigned download URLs, credential vending to a new IP, bulk temporary credential requests",
    "token_multi_network_rotation": "token used from many networks, rotating proxies, PAT from many IPs, credential used across many /24s",
    "uc_metadata_enumeration_burst": "Unity Catalog enumeration, listing tables and schemas in bulk, metadata discovery spike, storage credential listing",
    "uc_privilege_or_exposure_change": "ALL PRIVILEGES granted, MANAGE granted, grant to all account users, external access enabled, Delta Sharing recipient created, Lakebase superuser",
    "workspace_export_burst": "workspace export burst, exporting other users notebooks, exporting credential files, bulk notebook download",
}

_INTERVAL = re.compile(r"TIMERANGE_NOW\(\)\s*-\s*INTERVAL\s+(\d+)\s+(MINUTES?|HOURS?|DAYS?)\b", re.I)
# The run-as identity of a Lakewatch rule, and the identity of the analyst (or notebook runner) of a function.
RUNNER_LITERAL = "'{{runner_principal}}'"
INVOKER = "current_user()"
_MINUTES = {"MINUTE": 1, "HOUR": 60, "DAY": 1440}
# A pre-aggregation allow-list block (see cwdf_refused_auth_spray.yaml): the agent and notebooks have no
# allow-list table, so the block is dropped with the trailing allow-list step.
_PRE_AGG_ALLOWLIST = re.compile(r"^[ \t]*-- allow-list-begin\b[^\n]*\n.*?^[ \t]*-- allow-list-end[^\n]*\n",
                                re.M | re.S)


def _dur_minutes(text: str) -> int:
    return sum(int(n) * {"d": 1440, "h": 60, "m": 1, "s": 0}[u] for n, u in re.findall(r"(\d+)([dhms])", text))


def _interval(minutes: int) -> str:
    if minutes % 1440 == 0:
        return f"INTERVAL {minutes // 1440} DAYS"
    if minutes % 60 == 0:
        return f"INTERVAL {minutes // 60} HOURS"
    return f"INTERVAL {minutes} MINUTES"


def _in_timerange(sql: str) -> str:
    out, i = [], 0
    pat = re.compile(r"\bIN_TIMERANGE\s*\(", re.I)
    while (m := pat.search(sql, i)) is not None:
        depth, j = 1, m.end()
        while depth:
            depth += {"(": 1, ")": -1}.get(sql[j], 0)
            j += 1
        e = sql[m.end():j - 1].strip()
        out += [sql[i:m.start()], f"({e} >= window_start AND {e} < window_end)"]
        i = j
    out.append(sql[i:])
    return "".join(out)


def sub_tables(sql: str, mapping: dict[str, str]) -> str:
    """Rename table references outside string literals and -- comments (a rule may compare a column with
    the literal 'system.access.audit', and comments contain apostrophes)."""
    def rename(chunk: str) -> str:
        for t, name in mapping.items():
            chunk = re.sub(r"\b" + re.escape(t) + r"\b", lambda _m, v=name: v, chunk)
        return chunk

    out, i, n = [], 0, len(sql)
    while i < n:
        q, c = sql.find("'", i), sql.find("--", i)
        q, c = (n if q < 0 else q), (n if c < 0 else c)
        j = min(q, c)
        out.append(rename(sql[i:j]))
        if j >= n:
            break
        if c < q:  # comment: copy to end of line
            e = sql.find("\n", c)
            e = n if e < 0 else e
            out.append(sql[c:e])
            i = e
            continue
        k = q + 1
        while k < n:
            if sql[k] == "\\":
                k += 2
            elif sql[k] == "'" and k + 1 < n and sql[k + 1] == "'":  # '' inside a literal
                k += 2
            elif sql[k] == "'":
                break
            else:
                k += 1
        out.append(sql[q:k + 1])
        i = k + 1
    return "".join(out)


def window_minutes(rule: dict) -> int:
    return _dur_minutes(rule["schedule"]["at_least_every"]) + _dur_minutes(rule["timerange"]["extend_lookback"])


def function_body(rule: dict) -> str:
    """The rule query as a Genie function body over window_start / window_end."""
    q = rule["batch"]["sql"]["query"]
    cut = q.index("-- Allow-list")
    q = q[:cut].rstrip() + "\nSELECT * FROM findings"
    q = _PRE_AGG_ALLOWLIST.sub("", q)
    q = q.replace(RUNNER_LITERAL, INVOKER)
    q = q.replace("{{audit_table}}", "system.access.audit")
    q = _in_timerange(q)
    w = window_minutes(rule)

    def anchor(m):
        k = int(m.group(1)) * _MINUTES[m.group(2).upper().rstrip("S")]
        if k >= w:
            return "window_start" if k == w else f"(window_start - {_interval(k - w)})"
        return f"(window_end - {_interval(k)})"

    q = _INTERVAL.sub(anchor, q)
    q = re.sub(r"TIMERANGE_NOW\(\)", "window_end", q)
    for bad in (r"\{\{\w+\}\}", "TIMERANGE", "runner_principal", ";\n", r"(?<![\w.])window_(start|end)_"):
        if re.search(bad, q):
            raise ValueError(f"{rule['rule_name']}: {bad!r} left in the function body")
    return "\n".join(line.rstrip() for line in q.strip().splitlines())


def _name(rule: dict) -> str:
    return rule["rule_name"][len(PREFIX):]


def _sql_str(text: str) -> str:
    return " ".join(str(text).split()).replace("'", "''")


def _mitre_text(rule: dict) -> str:
    return ", ".join(m.get("sub_technique_id") or m["technique_id"] for m in rule.get("mitre") or [])


def function_comment(rule: dict) -> str:
    return (f"{' '.join(rule['description'].split())} MITRE {_mitre_text(rule)}. History windows end before window_start, "
            f"so any window length compares its events with what came before it; a window of "
            f"{_interval(window_minutes(rule)).lower()[9:]} matches one run of the Lakewatch rule {rule['rule_name']}. "
            f"Use for: {USE_FOR[_name(rule)]}.")


def function_sql(rule: dict, columns: list[list[str]]) -> str:
    name, body = _name(rule), function_body(rule)
    cols = ",\n".join(f"  {c:<28} {t:<10} COMMENT '{_sql_str(c)} (see lakewatch/rules/{rule['rule_name']}.yaml output)'"
                      for c, t in columns)
    indented = "\n".join("  " + ln if ln.strip() else ln for ln in body.splitlines())
    head = "\n".join("-- " + ln for ln in _wrap(rule["description"], 76))
    if RUNNER_LITERAL in rule["batch"]["sql"]["query"]:
        head += ("\n-- Marker exclusion: the exclusion below applies only to the identity that runs the function\n"
                 "-- (current_user(): the analyst, or the notebook runner). The Lakewatch rule applies it to its\n"
                 "-- run-as principal. A marker in a statement from anyone else does not hide it.")
    return (f"-- -----------------------------------------------------------------------------\n"
            f"-- detect_{name}: generated from lakewatch/rules/{rule['rule_name']}.yaml\n{head}\n"
            f"-- -----------------------------------------------------------------------------\n"
            f"CREATE OR REPLACE FUNCTION ${{CATALOG}}.${{SCHEMA}}.detect_{name}(\n"
            f"  window_start TIMESTAMP COMMENT 'Start of the search window (inclusive)',\n"
            f"  window_end   TIMESTAMP COMMENT 'End of the search window (exclusive)'\n"
            f")\nRETURNS TABLE (\n{cols}\n)\nCOMMENT '{_sql_str(function_comment(rule))}'\nRETURN\n{indented};\n")


def _wrap(text: str, width: int) -> list[str]:
    words, lines, cur = " ".join(str(text).split()).split(" "), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    return lines + ([cur] if cur else [])


def notebook(rule: dict) -> str:
    name, body = _name(rule), function_body(rule)
    marked = sub_tables(body, {t: f"@@{v}@@" for t, v in TABLE_VARS.items()})
    tables = sorted(t for t, v in TABLE_VARS.items() if f"@@{v}@@" in marked)
    q = marked.replace("{", "{{").replace("}", "}}")
    q = re.sub(r"@@(\w+)@@", r"{\1}", q)
    q = re.sub(r"(?<![\w.:])(window_start|window_end)\b", r"CAST(:\1 AS TIMESTAMP)", q)
    if '"""' in q:
        raise ValueError(f"{name}: triple quote in SQL")
    dscc = {
        "dscc": {
            "author": "Arun Pamulapati - Databricks",
            "created": "2026-12-02T12:00:00",
            "modified": "2026-12-02T12:00:00",
            "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cybersec-workspace-detection-app/{rule['rule_name']}")),
            "content_type": "detection",
            "detection": {
                "name": name.replace("_", " ").title().replace("Uc ", "UC ").replace("Sql ", "SQL ").replace("Api ", "API ")
                            .replace("Ip ", "IP ").replace(" Ip", " IP"),
                "description": " ".join(rule["description"].split()),
                "objective": " ".join(rule["objective"].split()),
                "taxonomy": [f"MITRE.{m['technique_id']}.{m['technique'].replace(' ', '_')}" for m in rule.get("mitre") or []],
                "fidelity": FIDELITY.get(rule["fidelity"], "low"),
                "category": "DETECTION",
                "false_positives": "see objective",
                "severity": rule["severity"].lower(),
                "platform": ["databricks"],
            },
        },
        "dscc-tests": {"tests": [{
            "function": name,
            "input": {"earliest": "2026-11-01", "latest": "2026-11-02"},
            "expect": {"count": ">=0", "schema": [], "data": None},
            "mocked_inputs": [{"table": t, "path": "None"} for t in tables],
        }]},
    }
    meta = yaml.safe_dump(dscc, sort_keys=False, width=88, allow_unicode=True)
    meta = "\n".join("# MAGIC " + ln if ln.strip() else "# MAGIC" for ln in meta.splitlines())
    default = "days=7" if window_minutes(rule) > 120 else "hours=24"
    loads = "\n".join(f'    {TABLE_VARS[t]} = spark.table("{t}")' for t in tables)
    kwargs = ", ".join(f"{TABLE_VARS[t]}={TABLE_VARS[t]}" for t in tables)
    sql = "\n".join("        " + ln if ln.strip() else "" for ln in q.splitlines())
    return f'''# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/{rule['rule_name']}.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_{name}`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
{meta}
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def {name}(earliest: str = None, latest: str = None):
    """{rule['rule_name']} over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta({default})).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

{loads}

    query = r"""
{sql}
    """
    return spark.sql(query, args={{"window_start": earliest, "window_end": latest}}, {kwargs})

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display({name}(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
'''


def example_entry(rule: dict) -> dict:
    name = _name(rule)
    start = "now-7d/s" if window_minutes(rule) > 120 else "now-24h/s"
    return {
        "id": hashlib.md5(f"cwdf-genie-example:{rule['rule_name']}".encode()).hexdigest(),
        "question": [f"detect_{name}"],
        "sql": ["SELECT *\n", f"FROM ${{catalog}}.${{schema}}.detect_{name}(\n", "  :start_time,\n", "  :end_time", "\n)"],
        "parameters": [
            {"name": "start_time", "type_hint": "DATETIME", "default_value": {"values": [start]}},
            {"name": "end_time", "type_hint": "DATETIME", "default_value": {"values": ["now/s"]}},
        ],
        "usage_guidance": [" ".join(function_comment(rule).split())],
    }


def load_rules(root: Path = ROOT) -> list[dict]:
    return [yaml.safe_load(p.read_text()) for p in sorted((root / "lakewatch" / "rules").glob(f"{PREFIX}*.yaml"))]


def _template_text(root: Path, rules: list[dict]) -> str:
    raw = (root / TEMPLATE.relative_to(ROOT)).read_text()
    key = '"example_question_sqls": '
    i = raw.index(key) + len(key)
    arr, end = json.JSONDecoder().raw_decode(raw, i)
    generated = {f"detect_{_name(r)}" for r in rules}
    kept = [e for e in arr if e["question"][0] not in generated]
    arr = kept + [example_entry(r) for r in rules]
    return raw[:i] + json.dumps(arr, indent=2, ensure_ascii=False).replace("\n", "\n    ") + raw[end:]


def build(root: Path = ROOT) -> dict[Path, str]:
    """{path: text} for every generated file."""
    rules = load_rules(root)
    columns = json.loads((root / COLUMNS.relative_to(ROOT)).read_text())
    missing = [r["rule_name"] for r in rules if r["rule_name"] not in columns or _name(r) not in USE_FOR]
    if missing:
        raise ValueError(f"no columns or USE_FOR entry for {missing}: run --refresh-columns / add USE_FOR")
    header = ("-- =============================================================================\n"
              "-- Genie Agent Trusted Assets -- attack families\n"
              "-- =============================================================================\n"
              "-- GENERATED by lakewatch/tools/build_family_assets.py from lakewatch/rules/cwdf_*.yaml.\n"
              "-- Do not edit: change the rule, then run the script.\n"
              "--\n"
              "-- Each function takes window_start (inclusive) and window_end (exclusive). History\n"
              "-- windows end before window_start, so the result for a window as long as one\n"
              "-- Lakewatch run (90 minutes for hourly rules, 25 hours for daily ones) is the\n"
              "-- rule's own result before its allow-list.\n"
              "--\n"
              "-- Reads system.access.audit, and for some functions system.query.history,\n"
              "-- system.serving.endpoint_usage or system.access.table_lineage.\n"
              "-- =============================================================================\n\n")
    sql = header + "\n".join(function_sql(r, columns[r["rule_name"]]) for r in rules)
    out = {root / FUNCTIONS_SQL.relative_to(ROOT): sql,
           root / TEMPLATE.relative_to(ROOT): _template_text(root, rules)}
    for r in rules:
        out[root / "base" / "detections" / NOTEBOOK_DIR[r["category"]] / f"{_name(r)}.py"] = notebook(r)
    return out


def refresh_columns(profile: str, warehouse_id: str) -> None:
    from databricks.sdk import WorkspaceClient
    from databricks.sdk.service.sql import StatementState

    w = WorkspaceClient(profile=profile)
    cols = {}
    for r in load_rules():
        body = function_body(r).replace("window_start", "(current_timestamp() - INTERVAL 1 HOUR)").replace(
            "window_end", "current_timestamp()")
        res = w.statement_execution.execute_statement(statement="DESCRIBE QUERY " + body, warehouse_id=warehouse_id,
                                                      wait_timeout="50s")
        while res.status.state in (StatementState.PENDING, StatementState.RUNNING):
            res = w.statement_execution.get_statement(res.statement_id)
        if res.status.state != StatementState.SUCCEEDED:
            raise RuntimeError(f"{r['rule_name']}: {res.status.error.message if res.status.error else res.status.state}")
        cols[r["rule_name"]] = [[row[0], row[1].upper()] for row in res.result.data_array]
        print(f"{r['rule_name']}: {len(cols[r['rule_name']])} columns")
    COLUMNS.write_text(json.dumps(cols, indent=1, sort_keys=True) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit 1 when a generated file is missing or stale")
    ap.add_argument("--refresh-columns", action="store_true", help="re-read output column types from a warehouse")
    ap.add_argument("--profile")
    ap.add_argument("--warehouse-id")
    a = ap.parse_args()
    if a.refresh_columns:
        if not (a.profile and a.warehouse_id):
            ap.error("--refresh-columns needs --profile and --warehouse-id")
        refresh_columns(a.profile, a.warehouse_id)
        return 0
    files = build()
    stale = [p for p, t in files.items() if not p.is_file() or p.read_text() != t]
    if a.check:
        for p in stale:
            print(f"stale: {p.relative_to(ROOT)}")
        return 1 if stale else 0
    for p, t in files.items():
        p.write_text(t)
    print(f"wrote {len(files)} files ({len(stale)} changed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
