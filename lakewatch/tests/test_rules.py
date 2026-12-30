"""Checks for the production Lakewatch rules in lakewatch/rules/.

    uv run --with pytest --with pyyaml pytest lakewatch/tests -q
"""
from __future__ import annotations

import ipaddress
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


# Rules whose principal allow-list entries are applied to the events before aggregation (a block between
# `-- allow-list-begin` and `-- allow-list-end`, removed from the notebook and Genie versions by build_family_assets).
# actor lists every principal of a multi-principal finding, so comparing a single principal with it never matches.
PRE_AGGREGATION_ALLOWLIST = {"cwdf_refused_auth_spray", "cwdf_one_new_ip_many_principals"}


@pytest.mark.parametrize("name", sorted(PRE_AGGREGATION_ALLOWLIST))
def test_principal_allowlist_applies_before_aggregation(name):
    query = load(ROOT / "lakewatch" / "rules" / f"{name}.yaml")["batch"]["sql"]["query"]
    assert query.count("-- allow-list-begin") == 1 and query.count("-- allow-list-end") == 1
    if name == "cwdf_refused_auth_spray":
        assert "pal.principal = coalesce(a.user_identity.email, a.request_params['user'])" in query
    assert "al.principal = f.actor" not in query, "f.actor is a list of principals; compare before aggregation"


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


# Marker words that a detection skips on (a statement or command containing one is not reported). Each skip must be
# scoped to the identity that runs the SQL: '{{runner_principal}}' in a Lakewatch rule, current_user() in a Genie
# function or notebook (its analyst, or the notebook runner). Anyone can put a marker in a comment.
SKIP_MARKERS = ("encoding_technique", "schema_searches", "secret_redaction_bypass", "PROVIDER_METADATA_QUERY",
                "hash_shards", "self_marker", "copy_into_self_check")
SKIP_IDENTITIES = ("current_user()", "{{runner_principal}}")


def _operand(text: str, start: int) -> str:
    """What a NOT or ~ applies to: the balanced (...) group that follows, or the rest of the line. Parentheses inside
    quoted literals (regexes) are ignored."""
    m = re.compile(r"\s*\(").match(text, start)
    if not m:
        return text[start:].split("\n", 1)[0]
    depth, quote = 0, None
    for i in range(m.end() - 1, len(text)):
        c = text[i]
        if quote:
            quote = None if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[m.end() - 1:i + 1]
    return text[m.end() - 1:]


def unscoped_marker_skips(text: str) -> list[str]:
    """Negated marker predicates whose negated expression names no identity. Comment lines are not code."""
    code = "\n".join(line for line in text.splitlines() if not re.match(r"\s*(--|#)", line))
    found = []
    for m in re.finditer(r"(?i)\bnot\b|~", code):
        op = _operand(code, m.end())
        if any(k.lower() in op.lower() for k in SKIP_MARKERS) and not any(i in op for i in SKIP_IDENTITIES):
            found.append(" ".join(op.split())[:160])
    return found


def test_marker_skip_scanner_catches_unscoped_and_passes_scoped():
    bad = [
        "AND lower(q.statement_text) NOT LIKE '%encoding_technique%'",
        "WHERE lower(COALESCE(a.cmd, '')) NOT LIKE '%encoding_technique%'",
        "AND NOT ((lower(code) LIKE '%secret_redaction_bypass%' OR lower(code) LIKE '%encoding_technique%'))",
        "~lower(col('statement_text')).contains(self_marker) &",
        "AND NOT (lower(statement_text) LIKE '%schema_searches%')",
    ]
    good = [
        "AND NOT (q.executed_by = current_user() AND lower(q.statement_text) LIKE '%encoding_technique%')",
        "~((col('executed_by') == current_user()) & lower(col('statement_text')).contains(self_marker)) &",
        "AND NOT (executed_by = '{{runner_principal}}' AND lower(statement_text) LIKE '%schema_searches%')",
        "AND NOT (COALESCE(a.user_identity.email, '') = current_user() AND lower(a.cmd) LIKE '%encoding_technique%')",
        "-- a comment that says NOT LIKE '%encoding_technique%' is not code",
        "WHERE x IS NOT NULL AND y <> 'System-User'",
    ]
    assert all(unscoped_marker_skips(t) for t in bad), [t for t in bad if not unscoped_marker_skips(t)]
    assert [t for t in good if unscoped_marker_skips(t)] == []


@pytest.mark.parametrize("path", sorted(
    [*(ROOT / "genie-agent" / "functions").glob("*.sql"),
     *(ROOT / "base" / "detections").rglob("*.py")]), ids=lambda p: p.name)
def test_generated_and_notebook_marker_skips_name_the_invoker(path):
    # Genie functions and notebooks run as whoever invokes them: the skip must name current_user().
    assert unscoped_marker_skips(path.read_text()) == []


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_rule_marker_skips_name_the_runner(path):
    assert unscoped_marker_skips(load(path)["batch"]["sql"]["query"]) == []


def test_family_skips_are_scoped_not_removed():
    # The generator must keep the identity condition (it used to drop it): each family rule that skips on a marker
    # keeps a runner-scoped skip in its function and in its notebook.
    sql = (ROOT / "genie-agent" / "functions" / "05_attack_families.sql").read_text()
    for name in ("cwdf_offensive_code_in_commands",):
        rule = load(RULES[[p.stem for p in RULES].index(name)])
        assert "'{{runner_principal}}'" in rule["batch"]["sql"]["query"], name
    assert sql.count("= current_user()") >= 1, "every family marker skip names current_user()"


def test_bulk_export_skips_only_the_runners_own_rule_notebooks():
    # Lakewatch exports each generated rule notebook from the run-as identity's home on every run. Skip those
    # exports only: the actor must be the runner AND the path its rules folder, so other exports by it still count.
    query = load(ROOT / "lakewatch" / "rules" / "cwda_bulk_notebook_export.yaml")["batch"]["sql"]["query"]
    m = re.search(r"AND NOT \(COALESCE\(a\.user_identity\.email, ''\) = '\{\{runner_principal\}\}'\s+"
                  r"AND startswith\(COALESCE\(a\.request_params\['notebookFullPath'\], ''\),\s+"
                  r"'/Workspace/Users/\{\{runner_principal\}\}/notebooks/rules/lakewatch-rule-'\)\)", query)
    assert m, "runner exclusion must pair the runner identity with its rules folder"
    assert query.count("notebooks/rules/lakewatch-rule-") == 1


def test_storage_keys_are_judged_per_key():
    # A secret reference on one spark_conf key must not hide a literal storage key on another.
    query = load(ROOT / "lakewatch" / "rules" / "cwdf_api_cluster_privileged_or_ephemeral.yaml")["batch"]["sql"]["query"]
    assert "LIKE '%{{secrets/%'" not in query, "whole-string secret check: judge each key's value instead"
    assert "from_json(" in query and "map_entries(" in query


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


def test_multi_device_objective_states_the_pacing():
    # The notebook reports a credential only when a login from another IP comes within threshold_secs (600 s) of the
    # previous login. A token replayed hours apart is not reported, so the Genie description must not promise it.
    nb = (ROOT / "base" / "detections" / "behavioral" / "session_hijacking_multi_device.py").read_text()
    assert "within 600 seconds (threshold_secs)" in nb
    genie = (ROOT / "genie-agent" / "functions" / "04_sessions_and_config.sql").read_text()
    assert "PAT used from two IPs within minutes" in genie
    assert "PAT used from two IPs," not in genie


_DOC_OR_PRIVATE = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10",
    "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]
FIXTURES = sorted((ROOT / "lakewatch" / "tests" / "fixtures").glob("*.yaml"))


def _fixture_addresses(node):
    # Source addresses only: the value of any key named ip or src_ip, at any depth of a fixture.
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("ip", "src_ip") and isinstance(value, str):
                yield value
            else:
                yield from _fixture_addresses(value)
    elif isinstance(node, list):
        for item in node:
            yield from _fixture_addresses(item)


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.stem)
def test_fixture_addresses_are_documentation_or_private(path):
    # Fixtures use documentation (RFC 5737, RFC 3849) and private addresses only; a real-looking address is not
    # an example for a public repository, and the rule's /24 and /64 keys are kept by those ranges.
    outside = []
    for value in _fixture_addresses(load(path)):
        try:
            address = ipaddress.ip_address(value.split("%")[0])
        except ValueError:
            continue
        if not any(address in net for net in _DOC_OR_PRIVATE):
            outside.append(value)
    assert not outside, f"move these addresses into documentation ranges: {sorted(set(outside))}"


def test_nothing_but_the_allow_list_follows_the_allow_list_marker():
    """The family generator cuts every cwdf query at "-- Allow-list" (the Genie and notebook forms have no allow-list
    table), so any other filter placed after the marker is silently lost from those forms."""
    import re
    bad = []
    for path in [r for r in RULES if r.name.startswith("cwdf_")]:
        q = yaml.safe_load(path.read_text())["batch"]["sql"]["query"]
        tail = q[q.index("-- Allow-list"):]
        body = re.sub(r"NOT EXISTS \(.*\)\s*$", "NOT EXISTS (...)", tail, flags=re.S)
        lines = [l.strip() for l in body.splitlines()[1:] if l.strip() and not l.strip().startswith("--")]
        if lines != ["SELECT f.* FROM findings AS f", "WHERE NOT EXISTS (...)"]:
            bad.append((path.name, lines))
    assert not bad, bad


BENIGN_HINTS = {"principal", "src_ip", "principal+src_ip", "none"}


def _check_benign(where: str, items, errors: list):
    if not isinstance(items, list):
        errors.append(f"{where}: benign_scenarios must be a list")
        return
    for i, item in enumerate(items):
        if not isinstance(item, dict) or set(item) != {"scenario", "allowlist_hint"}:
            errors.append(f"{where}: item {i} needs exactly scenario and allowlist_hint")
            continue
        if not isinstance(item["scenario"], str) or not item["scenario"].strip():
            errors.append(f"{where}: item {i} has an empty scenario")
        elif re.search(r"\.\s+[A-Z]", item["scenario"].strip()):
            errors.append(f"{where}: item {i} is more than one sentence")
        if item["allowlist_hint"] not in BENIGN_HINTS:
            errors.append(f"{where}: item {i} allowlist_hint {item['allowlist_hint']!r} is not one of {sorted(BENIGN_HINTS)}")


def test_benign_scenarios_are_structured():
    """Every detection says what legitimately fires it as a list (scenario + allow-list hint), not as free text.
    Notebooks carry it in the dscc header; cwdf_* and cwda_* rules carry it as the repository-only top-level key."""
    errors = []
    for path in RULES:
        rule = load(path)
        if "benign_scenarios" not in rule:
            errors.append(f"{path.name}: no benign_scenarios key")
        else:
            _check_benign(path.name, rule["benign_scenarios"], errors)
    for nb in sorted((ROOT / "base" / "detections").rglob("*.py")):
        text = nb.read_text()
        block = re.search(r"# MAGIC ```yaml\n(.*?)# MAGIC ```", text, re.S)
        assert block, f"{nb.name}: no dscc yaml block"
        lines = [re.sub(r"^# MAGIC ?", "", ln) for ln in block.group(1).splitlines()]
        det = (yaml.safe_load("\n".join(lines)) or {}).get("dscc", {}).get("detection", {})
        if "false_positives" in det:
            errors.append(f"{nb.name}: false_positives is replaced by benign_scenarios")
        if "benign_scenarios" not in det:
            errors.append(f"{nb.name}: no benign_scenarios key")
        else:
            _check_benign(nb.name, det["benign_scenarios"], errors)
    assert not errors, "\n".join(errors)


def test_benign_scenarios_never_reach_lakewatch():
    """benign_scenarios is repository documentation: deploy.py strips it when it renders a rule, so the rule sent
    to Lakewatch has no repo-only key, and the content hash does not change when only the scenarios change."""
    import importlib.util
    import tempfile
    spec = importlib.util.spec_from_file_location("lw_deploy", Path(__file__).resolve().parents[1] / "deploy.py")
    deploy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(deploy)
    assert deploy.REPO_ONLY == ("benign_scenarios",)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "r.yaml"
        path.write_text("rule_name: r\nbenign_scenarios:\n  - scenario: A backup job.\n    allowlist_hint: principal\n"
                        "batch: {sql: {query: x}}\nschedule: {at_least_every: 1h, enabled: false}\n")
        rendered = deploy.render(path, "cat", "sch", "wh", "system.access.audit")
    assert "benign_scenarios" not in rendered
    assert rendered["rule_name"] == "r"
    other = {**rendered, "benign_scenarios": [{"scenario": "Something else.", "allowlist_hint": "none"}]}
    assert deploy.content_hash(rendered) == deploy.content_hash(other)
    for path in RULES:
        rule = deploy.render(path, "{{catalog}}", "{{schema}}", "{{warehouse_id}}", "{{audit_table}}")
        assert not set(deploy.REPO_ONLY) & set(rule), path.name
