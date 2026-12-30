"""Evidence fields, the computed tier, fidelity from tier, the priority guide and the public text.

Everything here runs from committed files alone.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "lakewatch" / "tools"
sys.path.insert(0, str(TOOLS))
import build_evidence as BE  # noqa: E402
import impact  # noqa: E402

EVIDENCE = ROOT / "lakewatch" / "evidence"
DETECTIONS = sorted(p.stem for p in (ROOT / "base" / "detections").rglob("*.py"))
FIXTURES = sorted((ROOT / "lakewatch" / "tests" / "fixtures").glob("*.yaml"))
GUIDE = ROOT / "DETECTIONS.md"
README = ROOT / "README.md"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BUILD_GUIDE = _load("build_guide", TOOLS / "build_guide.py")
EXTRACT = _load("extract_detection_metadata", ROOT / "genie-agent" / "tools" / "extract_detection_metadata.py")


@pytest.fixture(scope="module")
def built():
    return BE.build_all(ROOT)


def _evidence(name: str) -> dict:
    return json.loads((EVIDENCE / f"{name}.json").read_text())


# ---- the files and their vocabularies -----------------------------------------------------------------------------

def test_one_evidence_file_per_detection():
    assert sorted(p.stem for p in EVIDENCE.glob("*.json")) == DETECTIONS


@pytest.mark.parametrize("name", DETECTIONS)
def test_evidence_file_is_the_computed_value(name, built):
    assert (EVIDENCE / f"{name}.json").read_text() == BE.evidence_text(built[name]), (
        f"lakewatch/evidence/{name}.json is stale: run uv run lakewatch/tools/build_evidence.py")


@pytest.mark.parametrize("name", DETECTIONS)
def test_every_value_is_a_fixed_word(name):
    e = _evidence(name)
    assert set(e) == {"noise", "scenarios", "depth", "speed", "tier", "status"}
    assert e["noise"] in BE.NOISE_WORDS
    assert e["depth"] in BE.DEPTH_WORDS
    assert e["speed"] in BE.SPEED_WORDS
    assert e["tier"] in BE.TIER_WORDS
    assert e["status"] in BE.STATUS_WORDS
    s = e["scenarios"]
    assert s in (BE.SCENARIO_ALL, BE.SCENARIO_NONE) or (
        s.startswith(BE.SCENARIO_PREFIX)
        and all(BE.SCENARIO_NAME.fullmatch(x) for x in s[len(BE.SCENARIO_PREFIX):].split(", ")))


@pytest.mark.parametrize("name", DETECTIONS)
def test_no_digits_in_evidence_except_the_speed_words(name):
    e = _evidence(name)
    assert not [v for k, v in e.items() if k != "speed" and re.search(r"\d", v)]


def test_speed_is_arithmetic_from_the_rule(built):
    facts = BE.facts(ROOT)
    for name, e in built.items():
        rule = facts[name]["rule"]
        assert e["speed"] == (BE.SPEED_NONE if rule is None else BE.speed_of(rule))


# ---- the tier -----------------------------------------------------------------------------------------------------

def test_tier_line_is_one_constant():
    assert BE.TIER_A_LINE == 0.5
    assert (BE.NOISE_UPPER["Moderate"], BE.NOISE_UPPER["Elevated"]) == (0.5, 1.0)


@pytest.mark.parametrize("noise,depth,scen,want", [
    ("Quiet", "Comprehensive", "all documented", "A"),
    ("Moderate", "Comprehensive", "all documented", "A"),
    ("Elevated", "Comprehensive", "all documented", "B"),
    ("Low", "Comprehensive", "all but: list-then-read", "B"),
    ("Low", "Extended", "all documented", "B"),
    ("Low", "Basic", "all documented", "B"),
    ("Noisy", "Comprehensive", "all documented", "D"),
    ("Noisy", "None", "not yet tested", "D"),
    ("not yet tested", "None", "not yet tested", "C"),
    ("Quiet", "None", "not yet tested", "C"),
    ("not yet tested", "Comprehensive", "all documented", "B"),
])
def test_tier_rules(noise, depth, scen, want):
    assert BE.tier_of(noise, depth, scen) == want


def test_depth_is_computed_from_the_fixture_and_a_passing_run(tmp_path):
    fx = tmp_path / "x.yaml"
    fx.write_text(yaml.safe_dump({"rows": [], "expect": {
        "hits": [{"a": 1, "scenario": "one"}, {"a": 2, "scenario": "two", "evasion": True}, {"a": 3, "scenario": "three"}],
        "misses": [{"a": 9}, {"a": 8}]}}))
    assert BE.fixture_labels(fx) == (["one", "two", "three"], 1, 3, 2)
    run = {"status": "pass", "missing": [], "rule_sha": "0" * 12, "fixture_sha": "0" * 12}
    f = {"fixture": fx, "one_source": True}
    comp = {"noise_testing": "extended", "review": "independent"}
    assert BE.depth_of(f, comp, run) == "Comprehensive"
    assert BE.depth_of(f, {"noise_testing": "standard", "review": "independent"}, run) == "Extended"
    assert BE.depth_of(dict(f, one_source=False), comp, run) == "Basic"
    assert BE.depth_of(f, comp, None) == "None"                        # no recorded run: no depth
    assert BE.depth_of(f, comp, dict(run, status="fail")) == "Basic"  # a failing run caps depth
    assert BE.depth_of({"fixture": None, "one_source": True}, comp, run) == "None"


def test_scenarios_need_a_recorded_run():
    run = {"status": "pass", "missing": [], "rule_sha": "0" * 12, "fixture_sha": "0" * 12}
    assert BE.scenarios_of(None, None) == "not yet tested"
    assert BE.scenarios_of({"missed_scenarios": []}, None) == "not yet tested"
    assert BE.scenarios_of(None, run) == "all documented"
    assert BE.scenarios_of(None, dict(run, missing=["two-scenario"])) == "all but: two-scenario"
    assert BE.scenarios_of({"missed_scenarios": ["one-scenario"]}, run) == "all but: one-scenario"
    assert BE.scenarios_of(None, dict(run, status="fail")) == "not yet tested"


def test_a_run_for_other_file_contents_is_stale(built):
    run = {"status": "pass", "missing": [], "rule_sha": "0" * 12, "fixture_sha": "0" * 12}
    assert BE.current_run(run, "cwdf_staged_code_one_time_run") is None
    real = BE.TF.content_hashes("cwdf_staged_code_one_time_run")
    assert BE.current_run(dict(run, **real), "cwdf_staged_code_one_time_run") is not None


def test_every_rule_takes_one_source_from_the_generated_outputs():
    missing = [d for d, f in BE.facts(ROOT).items() if f["rule"] is not None and not f["one_source"]]
    assert not missing, missing


def test_every_fixture_has_labelled_must_fire_cases():
    for path in FIXTURES:
        names, _, hits, misses = BE.fixture_labels(path)  # raises when a label is missing or malformed
        assert hits >= 1 and misses >= 1, path.name
        assert not [n for n in names if re.search(r"\d", n)], path.name


def test_tier_c_is_exactly_the_detections_without_fixtures(built):
    no_fixture = {d for d, f in BE.facts(ROOT).items() if f["fixture"] is None}
    assert {d for d, e in built.items() if e["tier"] == "C"} == no_fixture


# ---- fidelity from tier -----------------------------------------------------------------------------------------

def test_fidelity_is_the_tier_in_every_generated_place():
    tier = BE.tiers(ROOT)
    for path, text in BE.fidelity_writes(ROOT, tier).items():
        assert path.read_text() == text, f"{path.relative_to(ROOT)} disagrees with its tier: run build_evidence.py"


def test_cwda_rules_take_fidelity_from_the_tier(built):
    for path in (ROOT / "lakewatch" / "rules").glob("cwda_*.yaml"):
        rule = yaml.safe_load(path.read_text())
        det = Path(rule["annotations"]["source_notebook"]).stem
        assert rule["fidelity"] == BE.FIDELITY_FOR_TIER[built[det]["tier"]], path.name


def test_fidelity_mapping():
    assert BE.FIDELITY_FOR_TIER == {"A": "FIDELITY_HIGH", "B": "FIDELITY_MEDIUM",
                                    "C": "FIDELITY_INVESTIGATIVE", "D": "FIDELITY_INVESTIGATIVE"}


# ---- the words file is refused unless every value is a fixed word --------------------------------------------------

LABELS = {"some_detection": {"one-scenario", "two-scenario"}}


@pytest.mark.parametrize("bad", [
    {"detections": {"some_detection": {"noise": 0.3}}},                        # a number, not a band word
    {"detections": {"some_detection": {"noise": "about 3 a day"}}},            # free text
    {"detections": {"some_detection": {"noise": "Quiet", "count": 12}}},       # an unknown key
    {"detections": {"some_detection": {"noise": "Quiet", "note": "x"}}},       # an unknown key (free text)
    {"detections": {"some_detection": {"noise": "Quiet", "noise_testing": "1000 units"}}},
    {"detections": {"some_detection": {"noise": "Quiet", "review": "2026-01-01"}}},
    {"detections": {"some_detection": {"missed_scenarios": ["not-a-label"]}}},  # not in that fixture
    {"detections": {"some_detection": {"missed_scenarios": [3]}}},
    {"detections": {"unknown_detection": {"noise": "Quiet"}}},
    {"detections": {"some_detection": {"noise": "Quiet"}}, "extra": 4},
])
def test_words_file_with_anything_else_is_refused(bad):
    with pytest.raises(ValueError):
        BE.validate_words(bad, LABELS)


def test_words_file_with_fixed_words_is_accepted():
    got = BE.validate_words({"_note": "ignored", "detections": {"some_detection": {
        "noise": "Moderate", "noise_testing": "extended", "review": "independent",
        "missed_scenarios": ["two-scenario"]}}}, LABELS)
    assert got == {"some_detection": {"noise": "Moderate", "noise_testing": "extended", "review": "independent",
                                      "missed_scenarios": ["two-scenario"]}}


def test_fixture_run_record_is_words_only_and_names_only_labels():
    runs = BE.load_runs()
    labels = {f["rule_name"]: set(BE.fixture_labels(f["fixture"])[0]) for f in BE.facts(ROOT).values()
              if f["fixture"] is not None}
    assert set(BE.validate_fixture_run({"fixtures": runs}, labels)) == set(runs)
    with pytest.raises(ValueError):
        BE.validate_fixture_run({"fixtures": {"cwdf_staged_code_one_time_run": {
            "status": "pass", "missing": ["row-count-12"]}}}, labels)


def test_committed_words_file_holds_only_fixed_keys():
    data = yaml.safe_load((EVIDENCE / "_tested.yaml").read_text())
    assert set(data) == {"detections", "in_progress"}
    for name, entry in data["detections"].items():
        assert name in DETECTIONS
        assert set(entry) <= {"noise", "noise_testing", "review", "missed_scenarios"}
    assert all(n in DETECTIONS for n in data["in_progress"])


def test_shortlist_is_marked_full_validation_in_progress(built):
    shortlist = {"ingress_control_weakened", "verbose_audit_logging_disabled", "sso_config_changed",
                 "account_admin_privileged_role_assignment", "workspace_admin_privileged_role_assignment",
                 "metastore_admin_privilege_granted", "potential_data_movement_explicit_creds",
                 "potential_data_movement_sql_queries", "trufflehog_scan_detected"}
    assert {d for d, e in built.items() if e["status"]} == shortlist


def test_generated_files_hold_no_absolute_home_paths():
    for path in list(EVIDENCE.glob("*")) + [GUIDE, README, TOOLS / "build_evidence.py"]:
        text = path.read_text(errors="ignore")
        assert "/Users/" not in text and "/home/" not in text, path.name


# ---- the labels on the fixtures -----------------------------------------------------------------------------------

def test_try_fixtures_ignores_label_keys_only_when_the_output_has_no_such_column():
    tf = _load("try_fixtures", TOOLS / "try_fixtures.py")
    assert tf.matches({"actor": "a"}, {"actor": "a", "scenario": "x", "evasion": True})
    assert not tf.matches({"actor": "b"}, {"actor": "a", "scenario": "x"})
    assert not tf.matches({"actor": "a", "scenario": "y"}, {"actor": "a", "scenario": "x"})  # a real column is compared


def test_merging_keeps_existing_entries_unless_replace():
    existing = {"a": {"status": "pass"}, "b": {"status": "pass"}}
    tf = _load("try_fixtures", TOOLS / "try_fixtures.py")
    assert tf.merge_by_key(existing, {"a": {"status": "fail"}}, replace=False) == {"a": {"status": "fail"}, "b": {"status": "pass"}}
    assert tf.merge_by_key(existing, {"a": {"status": "fail"}}, replace=True) == {"a": {"status": "fail"}}


def test_the_extractor_fails_on_a_missing_evidence_file(tmp_path):
    ext = EXTRACT
    src = ROOT / "base" / "detections" / "behavioral" / "mfa_key_added.py"
    (tmp_path / "lakewatch").mkdir()
    (tmp_path / "lakewatch" / "impact_classes.yaml").write_text((ROOT / "lakewatch" / "impact_classes.yaml").read_text())
    nb = tmp_path / "base" / "detections" / "behavioral"
    nb.mkdir(parents=True)
    (nb / "mfa_key_added.py").write_text(src.read_text())
    with pytest.raises(FileNotFoundError):
        ext._parse_notebook(nb / "mfa_key_added.py", tmp_path)


def test_evidence_files_are_not_git_ignored():
    import subprocess
    for name in ("configuration_changes_high_priority", "sso_config_changed"):
        rel = f"lakewatch/evidence/{name}.json"
        r = subprocess.run(["git", "check-ignore", "-q", rel], cwd=ROOT, capture_output=True)
        if r.returncode == 2:  # not a git checkout
            pytest.skip("not a git checkout")
        assert r.returncode == 1, f"{rel} is ignored by .gitignore"


def test_first_sentence_is_whole_up_to_the_limit_and_uses_an_en_dash():
    s = BUILD_GUIDE.first_sentence("A short one -- with a dash. And more.")
    assert s == "A short one – with a dash."
    long = "word " * 80 + "end."
    cut = BUILD_GUIDE.first_sentence(long)
    assert len(cut) <= 221 and cut.endswith("…") and not cut[:-1].endswith("wor")


# ---- the guide and the README excerpt -----------------------------------------------------------------------------

def test_detections_md_is_the_generated_guide():
    guide, _ = BUILD_GUIDE.render(ROOT)
    assert GUIDE.read_text() == guide, "DETECTIONS.md is stale or hand-edited: run uv run lakewatch/tools/build_guide.py"


def test_readme_start_here_excerpt_is_current():
    _, block = BUILD_GUIDE.render(ROOT)
    assert BUILD_GUIDE.splice_readme(README.read_text(), block) == README.read_text(), (
        "README start-here excerpt is stale: run uv run lakewatch/tools/build_guide.py")


def test_guide_lists_every_detection_once():
    guide = GUIDE.read_text()
    for name in DETECTIONS:
        assert len(re.findall(r"\[" + re.escape(name) + r"\]\(", guide)) == 1, name


def test_guide_order_is_tier_then_impact_then_noise_then_name():
    recs = BUILD_GUIDE.records(ROOT)
    keys = [(BUILD_GUIDE.TIER_ORDER[r["tier"]], BUILD_GUIDE.IMPACT_ORDER[r["impact"]],
             BUILD_GUIDE.NOISE_ORDER[r["noise"]], r["detection"]) for r in recs]
    assert keys == sorted(keys)


# ---- public text: template prose, fixed words, names, links and first sentences only -------------------------------

_SRC = (TOOLS / "build_guide.py").read_text()
# The generator's own literal text, with implicit string concatenation joined and whitespace removed for matching.
_TEMPLATE = re.sub(r"\s+", "", re.sub(r"\(\{[^}]*\}\)", "", re.sub(r'"\s*\n\s*f?"', "", _SRC))).replace('\\"', '"')
_LINK = re.compile(r"\[([a-z_]+)\]\((base/detections/[a-z-]+/([a-z_]+)\.py)\)")


def _impact_and_stage_cells():
    table = impact.classes(ROOT / "lakewatch" / "impact_classes.yaml")
    cells = {f"{c['impact']} · {cls.replace('_', ' ')}" for cls, c in table.items()}
    return cells, {c["stage"] for c in table.values()}


def _split_row(line: str) -> list[str]:
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]


def _tables(text: str):
    lines, out, i = text.splitlines(), [], 0
    while i < len(lines):
        if lines[i].startswith("|") and i + 1 < len(lines) and re.fullmatch(r"\|(-+\|)+", lines[i + 1].strip()):
            header, rows, j = _split_row(lines[i]), [], i + 2
            while j < len(lines) and lines[j].startswith("|"):
                rows.append(_split_row(lines[j]))
                j += 1
            out.append((header, rows))
            i = j
        else:
            i += 1
    return out


def _prose(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("|")]


def _template_ok(raw: str) -> bool:
    norm = re.sub(r"\(\d+\)", "", raw)          # counts in headings are the only dynamic part of the prose
    norm = re.sub(r"^(- |> )", "", norm)
    norm = re.sub(r"\s+", "", norm)
    return norm in _TEMPLATE


def test_generated_public_text_is_template_words_names_and_first_sentences_only():
    recs = BUILD_GUIDE.records(ROOT)
    firsts = {BUILD_GUIDE.esc(r["first"]) for r in recs}
    impacts, stages = _impact_and_stage_cells()
    fixed = set(BE.NOISE_WORDS) | {BE.SCENARIO_ALL, BE.SCENARIO_NONE} | set(BE.DEPTH_WORDS) | set(BE.SPEED_WORDS) \
        | set(BE.TIER_WORDS) | {"full validation in progress", "", "—"}
    forms = {"LW", "NB", "Genie"}
    _, block = BUILD_GUIDE.render(ROOT)
    problems = []

    def cell_ok(cell: str) -> bool:
        if cell in fixed or cell in impacts or cell in firsts or cell in stages or re.fullmatch(r"\d+", cell):
            return True
        if cell.startswith(BE.SCENARIO_PREFIX):
            return all(BE.SCENARIO_NAME.fullmatch(x) for x in cell[len(BE.SCENARIO_PREFIX):].split(", "))
        if all(part in forms for part in cell.split(" · ")):
            return True
        m = _LINK.fullmatch(cell)
        return bool(m) and m.group(1) == m.group(3) and (ROOT / m.group(2)).is_file()

    for label, doc in (("DETECTIONS.md", GUIDE.read_text()), ("README start-here excerpt", block)):
        for header, rows in _tables(doc):
            problems += [(label, "header", h) for h in header if h and h.replace(" ", "") not in _TEMPLATE.replace("\\", "")]
            for row in rows:
                problems += [(label, "cell", c) for c in row if not cell_ok(c)]
        for line in _prose(doc):
            if not _template_ok(line):
                problems.append((label, "prose", line[:80]))
    assert not problems, problems[:20]
