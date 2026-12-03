"""Checks for the production Lakewatch rules in lakewatch/rules/.

    uv run --with pytest --with pyyaml pytest lakewatch/tests -q
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
RULES = sorted((ROOT / "lakewatch" / "rules").glob("*.yaml"))
PLACEHOLDERS = {"catalog", "schema", "warehouse_id", "audit_table", "allowlist_table", "runner_principal"}
SEVERITIES = {"Informational", "Low", "Medium", "High", "Critical"}
FIDELITIES = {"FIDELITY_DEVELOPMENT", "FIDELITY_INVESTIGATIVE", "FIDELITY_MEDIUM", "FIDELITY_HIGH"}
TACTICS = {"Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
           "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
           "Collection", "Command and Control", "Exfiltration", "Impact"}


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def test_there_are_rules():
    assert RULES, "no rule files in lakewatch/rules/"


def test_generated_rules_are_current():
    """cwda_* files are generated from genie-agent/functions + the notebooks; they must not drift."""
    res = subprocess.run([sys.executable, str(ROOT / "lakewatch/tools/build_rules.py"), "--check"],
                         capture_output=True, text=True)
    assert res.returncode == 0, "run `uv run lakewatch/tools/build_rules.py`:\n" + res.stdout + res.stderr


def test_family_assets_are_current():
    """The notebook and Genie Agent versions of the cwdf_* rules are generated from the rules; they must not drift."""
    res = subprocess.run([sys.executable, str(ROOT / "lakewatch/tools/build_family_assets.py"), "--check"],
                         capture_output=True, text=True)
    assert res.returncode == 0, "run `uv run lakewatch/tools/build_family_assets.py`:\n" + res.stdout + res.stderr


def test_family_table_rename_skips_literals_and_comments():
    sys.path.insert(0, str(ROOT / "lakewatch" / "tools"))
    import build_family_assets as B

    sql = ("-- the rules' runner reads system.access.audit\nFROM system.access.audit AS a -- can't\n"
           "WHERE a.t = 'system.access.audit' AND a.u LIKE '%--x%' AND a.v = 'it''s' JOIN system.access.audit")
    assert B.sub_tables(sql, {"system.access.audit": "X"}) == (
        "-- the rules' runner reads system.access.audit\nFROM X AS a -- can't\n"
        "WHERE a.t = 'system.access.audit' AND a.u LIKE '%--x%' AND a.v = 'it''s' JOIN X")


def test_family_function_body_has_no_rule_runtime_syntax():
    sys.path.insert(0, str(ROOT / "lakewatch" / "tools"))
    import build_family_assets as B

    for rule in B.load_rules():
        body = B.function_body(rule)
        assert "-- Allow-list" not in body and "allowlist" not in body.lower()
        assert body.rstrip().endswith("SELECT * FROM findings")
        assert "window_start" in body and "window_end" in body


def test_every_detection_notebook_is_in_a_threat_model():
    text = (ROOT / "lib" / "threat_model_mappings.py").read_text()
    mapped = set(re.findall(r'"((?:event-based|behavioral)/\w+)"', text))
    notebooks = {f"{p.parent.name}/{p.stem}" for p in (ROOT / "base" / "detections").glob("*/*.py")}
    notebooks -= {"behavioral/group_created"}  # routine admin activity, deliberately in no threat model
    assert not notebooks - mapped, f"add to lib/threat_model_mappings.py: {sorted(notebooks - mapped)}"


def test_rule_names_unique_and_match_file():
    names = [load(p)["rule_name"] for p in RULES]
    assert len(names) == len(set(names))
    for p in RULES:
        assert load(p)["rule_name"] == p.stem


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_rule_shape(path: Path):
    rule = load(path)
    text = path.read_text()
    assert set(re.findall(r"\{\{\s*(\w+)\s*\}\}", text)) <= PLACEHOLDERS
    assert rule["catalog_name"] == "{{catalog}}" and rule["schema_name"] == "{{schema}}"
    assert rule["batch"]["warehouse_id"] == "{{warehouse_id}}"
    assert rule["severity"] in SEVERITIES
    assert rule["fidelity"] in FIDELITIES
    assert rule["description"].strip() and rule["objective"].strip()
    assert rule["schedule"]["enabled"] is False, "ship rules disabled; deploy.py --enable turns them on"
    assert re.fullmatch(r"\d+[mhd]", rule["schedule"]["at_least_every"])
    assert re.fullmatch(r"\d+[mhd]", rule["timerange"]["extend_lookback"])


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_query_uses_the_run_window(path: Path):
    """Every rule scopes its scan with IN_TIMERANGE (backfill, the Query page and late events all
    depend on it) and never anchors on the wall clock."""
    query = load(path)["batch"]["sql"]["query"]
    assert "IN_TIMERANGE(" in query
    assert not re.search(r"\bcurrent_(timestamp|date)\s*\(", query, re.I), "use TIMERANGE_NOW(), not now()"
    assert ":start_time" not in query and ":end_time" not in query
    assert not re.search(r"\b(FROM|JOIN)\s+system\.access\.audit\b", query, re.I), \
        "read {{audit_table}} so the rule can run on a test table"


def test_setup_grants_every_system_table_the_rules_read():
    """SETUP.md step 7.6 grants the run-as service principal SELECT on each system table a rule reads;
    a rule that reads one more would fail at run time under the service principal."""
    read = set()
    for p in RULES:
        query = load(p)["batch"]["sql"]["query"]
        read |= {m.lower() for m in re.findall(r"\b(?:FROM|JOIN)\s+(system\.\w+\.\w+)", query, re.I)}
    read.add("system.access.audit")  # every rule reads it through {{audit_table}}
    setup = (ROOT / "lakewatch" / "SETUP.md").read_text()
    granted = {m.lower() for m in re.findall(r"GRANT SELECT\s+ON TABLE\s+(system\.\w+\.\w+)", setup)}
    assert read <= granted, f"add GRANTs to SETUP.md step 7.6 for: {sorted(read - granted)}"


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_mitre_mapping(path: Path):
    for m in load(path).get("mitre") or []:
        assert m["taxonomy"] == "Enterprise"
        assert m["tactic"] in TACTICS, m
        assert re.fullmatch(r"T\d{4}", m["technique_id"]), m
        assert m["technique"].strip()
        if "sub_technique_id" in m:
            assert re.fullmatch(r"T\d{4}\.\d{3}", m["sub_technique_id"]), m


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_output_context(path: Path):
    """Signals carry the same keys across rules, so correlation and triage can join on them."""
    out = load(path)["output"]
    assert out["event_time_column"]
    assert "actor" in out["context"], "every signal names the identity in context.actor"
    for key in re.findall(r"\{(\w+)\}", out["summary"]):
        assert key in {v.strip("{}") for v in out["context"].values()} | set(out["context"]), key


def test_deploy_hash_ignores_enabled_state_and_run_as():
    import importlib.util
    spec = importlib.util.spec_from_file_location("lw_deploy", Path(__file__).resolve().parents[1] / "deploy.py")
    deploy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(deploy)
    rule = {"rule_name": "r", "schedule": {"at_least_every": "1h", "enabled": False}, "batch": {"sql": {"query": "x"}}}
    moved = {**rule, "schedule": {**rule["schedule"], "enabled": True}, "run_as_principal": "sp-app-id"}
    assert deploy.content_hash(rule) == deploy.content_hash(moved)
    assert deploy.content_hash(rule) != deploy.content_hash({**rule, "batch": {"sql": {"query": "y"}}})


def test_prune_disables_by_default_and_documents_alert_loss():
    text = (Path(__file__).resolve().parents[1] / "deploy.py").read_text()
    assert '"--prune-delete"' in text and "deletes their alerts" in text
    prune_block = text[text.index("if a.prune or a.prune_delete:"):]
    assert prune_block.index('"enabled": False') > 0 and "if a.prune_delete:" in prune_block


def test_deduplication_window_uses_interval_strings():
    # Lakewatch rejects short forms such as 24h in deduplication_time_window: it must be 'automatic'
    # or an interval string like '24 hours', '7 days' or '1 day 2 hours'. Schedules keep the short form.
    lakewatch = Path(__file__).resolve().parents[1]
    files = sorted([*lakewatch.glob("rules/*.yaml"), *lakewatch.glob("templates/*.yaml"),
                    *lakewatch.glob("demo/rules/*.yaml")])
    assert files
    unit = r"\d+ (minute|hour|day|week)s?"
    pattern = re.compile(rf"^(automatic|{unit}( {unit})*)$")
    bad = {}
    for path in files:
        rule = yaml.safe_load(path.read_text().replace("{{", "").replace("}}", ""))
        window = rule.get("deduplication_time_window")
        if window is not None and not pattern.match(str(window)):
            bad[path.name] = window
    assert not bad, bad


# Alert summaries name the entity only. Lakewatch collates signals into an open alert by (rule, version, summary) within
# the findings collation window, so a count or other per-run value in the summary keeps repeat signals for the same
# entity out of one alert. Counts belong in output.context.
SUMMARY_TOKENS = {
    "actor", "actor_kind", "src_ip", "source_ip", "action", "kind", "technique", "reason", "change_kind", "securable",
    "target", "target_user", "target_kind", "client", "credential_type", "net24", "ua_family", "user_agent",
    "trigger_action", "trigger_actor", "group_name", "auth_method", "executed_as", "endpoint", "config_change",
    "severity", "setting_type", "grant_path", "surface", "encoding_technique", "status_code",
}


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_summary_names_the_entity_only(path):
    rule = load(path)
    used = set(re.findall(r"\{(\w+)\}", rule["output"]["summary"]))
    assert used <= SUMMARY_TOKENS, f"per-run values in the summary (move them to context): {sorted(used - SUMMARY_TOKENS)}"
    assert used <= set(rule["output"]["context"]) | {"actor"}, "every summary value is also in context"


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_rule_applies_the_allowlist(path):
    query = load(path)["batch"]["sql"]["query"]
    assert "{{allowlist_table}}" in query and f"al.rule IN ('*', '{path.stem}')" in query, \
        "every rule drops findings that match the allow-list table, keyed by its own name"


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_no_text_marker_switches_a_rule_off(path):
    # A marker in command or query text excludes only the rule runner's own SQL (actor = {{runner_principal}}).
    # On its own, anyone could put it in a comment and hide from the rule.
    query = load(path)["batch"]["sql"]["query"]
    assert not re.search(r"NOT\s+LIKE\s+'%(secret_redaction_bypass|encoding_technique|schema_searches|"
                         r"provider_metadata_query)%'", query, re.I)
    for marker in ("secret_redaction_bypass%", "schema_searches%", "PROVIDER_METADATA_QUERY%"):
        for line in (i for i, l in enumerate(query.splitlines()) if f"LIKE '%{marker}'" in l):
            window = "\n".join(query.splitlines()[max(0, line - 2):line + 1])
            assert "{{runner_principal}}" in window, f"marker {marker!r} must be tied to the runner principal"


def test_bulk_export_skips_only_the_runners_own_rule_notebooks():
    # Lakewatch exports each generated rule notebook from the run-as identity's home on every run. Skip those
    # exports only: the actor must be the runner AND the path its rules folder, so other exports by it still count.
    query = load(ROOT / "lakewatch" / "rules" / "cwda_bulk_notebook_export.yaml")["batch"]["sql"]["query"]
    m = re.search(r"AND NOT \(COALESCE\(a\.user_identity\.email, ''\) = '\{\{runner_principal\}\}'\s+"
                  r"AND startswith\(COALESCE\(a\.request_params\['notebookFullPath'\], ''\),\s+"
                  r"'/Workspace/Users/\{\{runner_principal\}\}/notebooks/rules/lakewatch-rule-'\)\)", query)
    assert m, "runner exclusion must pair the runner identity with its rules folder"
    assert query.count("notebooks/rules/lakewatch-rule-") == 1


# The user agent is set by the caller. In these rules it may add evidence for a finding but never drops one.
UA_AS_EVIDENCE = {"cwdf_identity_provisioning_anomaly", "cwdf_discovery_breadth_or_novel_actions",
                  "cwdf_suspicious_client_user_agent"}


@pytest.mark.parametrize("path", [p for p in RULES if p.stem.startswith("cwdf_")], ids=lambda p: p.stem)
def test_user_agent_alone_never_excludes(path):
    if path.stem in UA_AS_EVIDENCE:
        return
    query = load(path)["batch"]["sql"]["query"]
    bare = re.findall(r"AND\s+NOT\s+coalesce\(\s*[\w.]*user_agent", query, re.I)
    assert not bare, "a user-agent exclusion must also require a private or platform source"


def _deploy_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("lw_deploy2", Path(__file__).resolve().parents[1] / "deploy.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_deploy_leaves_rules_edited_outside_the_repo_alone():
    deploy = _deploy_module()
    path = RULES[0]
    rule = deploy.with_annotations(deploy.render(path, "c", "s", "w", "system.access.audit", "c.s.cwd_allowlist", "sp"))
    remote = {**rule, "name": "rules/1", "run_as_principal": "sp", "status": {"job_id": 1}}
    assert not deploy.edited_outside(remote), "an untouched deployed rule is not an edit"
    edited = {**remote, "batch": {**remote["batch"], "sql": {"query": remote["batch"]["sql"]["query"] + "\n-- tuned"}}}
    assert deploy.edited_outside(edited), "a UI edit to the SQL is detected"
    toggled = {**remote, "schedule": {**remote["schedule"], "enabled": True}, "suppress_until_time": "2030-01-01"}
    assert not deploy.edited_outside(toggled), "enabling or suppressing a rule is not an edit"
    assert deploy.edited_outside({k: v for k, v in remote.items() if k != "annotations"}), "no stored hash: hands off"


def test_deploy_renders_allowlist_and_runner():
    deploy = _deploy_module()
    path = next(p for p in RULES if "{{runner_principal}}" in p.read_text())
    rule = deploy.render(path, "c", "s", "w", "system.access.audit", "c.s.cwd_allowlist", "o'brien@x.com")
    query = rule["batch"]["sql"]["query"]
    assert "`c`.`s`.`cwd_allowlist`" in query and "'o''brien@x.com'" in query and "{{" not in query.replace("{{secrets/", "")
    empty = deploy.render(path, "c", "s", "w", "system.access.audit")["batch"]["sql"]["query"]
    assert "WHERE 1 = 0" in empty, "without a table (dry run before it exists) the allow-list is empty"
