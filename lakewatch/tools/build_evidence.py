# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml>=6"]
# ///
"""Compute each detection's public evidence fields and its tier, and derive fidelity from the tier.

    uv run lakewatch/tools/build_evidence.py                          # write lakewatch/evidence/*.json, sync fidelity
    uv run lakewatch/tools/build_evidence.py --check                  # exit 1 when anything is stale
    uv run lakewatch/tools/build_evidence.py --import-words PATH      # merge a noise words file (validated), then build
    uv run lakewatch/tools/build_evidence.py --fixture-run PATH       # merge a try_fixtures --record file, then build
    (add --replace to an import to overwrite the committed file instead of merging)

Public fields, per detection (lakewatch/evidence/<detection>.json). Every value is a word from a closed vocabulary; anything
else fails the build:

    noise      Quiet | Low | Moderate | Elevated | Noisy | not yet tested           (alerts per workspace-day in noise testing)
    scenarios  all documented | all but: <scenario names> | not yet tested       (names come from the rule's own fixture)
    depth      None | Basic | Extended | Comprehensive                             (which kinds of test the rule has passed)
    speed      within about 2 h | within about a day | —                          (arithmetic: schedule + lookback)
    tier       A | B | C | D                                                      (computed here, never typed)
    status     "" | full validation in progress                                    (the shortlist in _tested.yaml)

Committed inputs:
    lakewatch/evidence/_tested.yaml        noise, noise_testing, review and missed scenario names per detection; in_progress
    lakewatch/evidence/_fixture_runs.yaml  per fixture: pass or fail, the scenario names that did not show up, and short
                                           hashes of the rule and fixture the run was made against
    lakewatch/tests/fixtures/*.yaml        must-fire (hits) and must-not-fire (misses) cases, with scenario labels

A recorded run counts only while its hashes match the current rule and fixture files; a stale run counts as missing.

Depth (first match wins):
    None           no fixture with both a must-fire and a must-not-fire case, or no recorded passing run
    Basic          the recorded run passed: a planted attack it must catch, and a near miss it must not
    Extended       Basic, plus at least 3 must-fire cases including one evasion case and at least 2 must-not-fire cases,
                   and the Lakewatch and Genie forms come from one source (one_source)
    Comprehensive  Extended, plus noise_testing "extended" and review "independent" in the words file
A failing recorded run caps depth at Basic.

one_source is checked against the generated outputs:
    cwdf_*  the rule is the source: its notebook says it is generated from the rule, and the Genie function detect_<name>
            is in genie-agent/functions/05_attack_families.sql
    cwda_*  the rule is generated from the Genie function: its header says build_rules.py generated it, and the function it
            names is in genie-agent/functions

Scenarios: not yet tested without a recorded run. Otherwise all documented, unless a scenario was missed in the run or
in the words file, which gives all but: <names>. A failing run with no named miss is not yet tested.

Tier (first match wins):
    D  noise band Noisy
    C  depth None
    A  depth Comprehensive, scenarios all documented, noise at or under TIER_A_LINE
    B  everything else with depth

Fidelity comes from the tier (never typed): A -> FIDELITY_HIGH, B -> FIDELITY_MEDIUM, C and D -> FIDELITY_INVESTIGATIVE.
This script writes that value into lakewatch/rules/cwdf_*.yaml and into the dscc header of every detection notebook
(high, medium or low). build_rules.py derives the cwda_*.yaml value from the same mapping. tests/test_evidence.py fails
when a value disagrees with the tier.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import try_fixtures as TF  # noqa: E402  (fixture metadata keys, content hashes, merge rule)

RULES = ROOT / "lakewatch" / "rules"
DETECTIONS = ROOT / "base" / "detections"
EVIDENCE = ROOT / "lakewatch" / "evidence"
TESTED = EVIDENCE / "_tested.yaml"
RUNS = EVIDENCE / "_fixture_runs.yaml"

# ---- the one line ------------------------------------------------------------------------------------------------
TIER_A_LINE = 0.5   # alerts per workspace-day in noise testing; a noise band at or under this line can be Tier A

# ---- closed vocabularies -----------------------------------------------------------------------------------------
NOISE_UPPER = {"Quiet": 0.1, "Low": 0.25, "Moderate": 0.5, "Elevated": 1.0, "Noisy": None}
NOISE_WORDS = tuple(NOISE_UPPER) + ("not yet tested",)
SCENARIO_ALL = "all documented"
SCENARIO_NONE = "not yet tested"
SCENARIO_PREFIX = "all but: "
DEPTH_WORDS = ("None", "Basic", "Extended", "Comprehensive")
SPEED_2H = "within about 2 h"
SPEED_DAY = "within about a day"
SPEED_NONE = "—"
SPEED_WORDS = (SPEED_2H, SPEED_DAY, SPEED_NONE)
STATUS_WORDS = ("", "full validation in progress")
TIER_WORDS = ("A", "B", "C", "D")
NOTEBOOK_TESTING_WORDS = ("none", "standard", "extended")
REVIEW_WORDS = ("none", "self", "independent")
SCENARIO_NAME = re.compile(r"[a-z]+(?:-[a-z]+)*")  # letters and hyphens only
SHA = re.compile(r"[0-9a-f]{12}")

FIDELITY_FOR_TIER = {"A": "FIDELITY_HIGH", "B": "FIDELITY_MEDIUM", "C": "FIDELITY_INVESTIGATIVE",
                     "D": "FIDELITY_INVESTIGATIVE"}
NOTEBOOK_FIDELITY = {"FIDELITY_HIGH": "high", "FIDELITY_MEDIUM": "medium", "FIDELITY_INVESTIGATIVE": "low"}
_FID_LINE = re.compile(r"^fidelity: (FIDELITY_[A-Z]+)$", re.M)
_NB_FID_LINE = re.compile(r"^(# MAGIC\s+fidelity: )(high|medium|low)[ \t]*$", re.M)


def speed_of(rule: dict | None) -> str:
    """Within about 2 h for an hourly rule with a short lookback; within about a day for a daily rule."""
    if not rule:
        return SPEED_NONE
    total = _minutes(rule["schedule"]["at_least_every"]) + _minutes(rule["timerange"]["extend_lookback"])
    if total <= 120:
        return SPEED_2H
    if total <= 26 * 60:
        return SPEED_DAY
    raise ValueError(f"{rule['rule_name']}: run window of {total} minutes has no speed word")


def _minutes(text: str) -> int:
    m = re.fullmatch(r"(\d+)([mhd])", text)
    if not m:
        raise ValueError(f"unreadable duration {text!r}")
    return int(m.group(1)) * {"m": 1, "h": 60, "d": 1440}[m.group(2)]


# ---- repo facts ---------------------------------------------------------------------------------------------------
def detection_names(root: Path = ROOT) -> list[str]:
    return sorted(p.stem for p in (root / "base" / "detections").rglob("*.py"))


def _rule_detection(rule: dict) -> str:
    src = (rule.get("annotations") or {}).get("source_notebook")
    if src:  # cwda_*: generated from a notebook
        return Path(src).stem
    return rule["rule_name"][len("cwdf_"):]  # cwdf_*: the rule is the source; its name is the detection name


def _one_source(root: Path, rule_name: str, rule: dict) -> bool:
    funcs = root / "genie-agent" / "functions"
    if rule_name.startswith("cwdf_"):
        name = rule_name[len("cwdf_"):]
        sql = funcs / "05_attack_families.sql"
        if not sql.is_file() or f"detect_{name}(" not in sql.read_text():
            return False
        marker = f"Generated from `lakewatch/rules/{rule_name}.yaml`"
        return any(marker in p.read_text() for p in (root / "base" / "detections").rglob(f"{name}.py"))
    fn = (rule.get("annotations") or {}).get("source_function")
    header = (RULES / f"{rule_name}.yaml").read_text().startswith("# Generated by lakewatch/tools/build_rules.py")
    text = "\n".join(p.read_text() for p in funcs.glob("*.sql"))
    return bool(fn) and header and f"{fn}(" in text


def facts(root: Path = ROOT) -> dict[str, dict]:
    """detection -> {rule (dict or None), rule_name, fixture (Path or None), one_source (bool)}."""
    out = {d: {"rule": None, "rule_name": None, "fixture": None, "one_source": False} for d in detection_names(root)}
    for path in sorted((root / "lakewatch" / "rules").glob("cwd*_*.yaml")):
        rule = yaml.safe_load(path.read_text())
        det = _rule_detection(rule)
        if det not in out:
            raise ValueError(f"{path.name}: no detection notebook named {det}")
        fx = root / "lakewatch" / "tests" / "fixtures" / f"{rule['rule_name']}.yaml"
        out[det].update(rule=rule, rule_name=rule["rule_name"], fixture=fx if fx.is_file() else None,
                        one_source=_one_source(root, rule["rule_name"], rule))
    return out


def fixture_labels(fx: Path) -> tuple[list[str], int, int, int]:
    """(scenario names of the must-fire cases, evasion count, must-fire count, must-not-fire count)."""
    data = yaml.safe_load(fx.read_text()) or {}
    expect = data.get("expect") or {}
    hits, misses = expect.get("hits") or [], expect.get("misses") or []
    names = []
    for h in hits:
        if not isinstance(h, dict) or not isinstance(h.get("scenario"), str) or not SCENARIO_NAME.fullmatch(h["scenario"]):
            raise ValueError(f"{fx.name}: every must-fire case needs a scenario label of letters and hyphens")
        names.append(h["scenario"])
    evasions = sum(1 for h in hits if h.get("evasion") is True)
    return names, evasions, len(hits), len(misses)


# ---- words and run records (validated) ----------------------------------------------------------------------------
def validate_words(data: object, labels: dict[str, set[str]]) -> dict[str, dict]:
    """The noise words file: {detections: {name: {noise, noise_testing, review, missed_scenarios}}}.

    Every value must be a fixed word; missed scenario names must be scenario labels of that detection's fixture.
    Anything else (numbers, counts, dates, free text, unknown keys) is refused.
    """
    if not isinstance(data, dict) or not set(data) <= {"_note", "detections"}:
        raise ValueError("words input: top level must be detections (plus an ignored _note)")
    dets = data.get("detections")
    if not isinstance(dets, dict):
        raise ValueError("words input: detections must be a mapping")
    out: dict[str, dict] = {}
    for name, entry in dets.items():
        if name not in labels:
            raise ValueError(f"words input: {name!r} is not a detection in this repository")
        if not isinstance(entry, dict) or not set(entry) <= {"noise", "noise_testing", "review", "missed_scenarios"}:
            raise ValueError(f"words input: {name}: only noise, noise_testing, review, missed_scenarios are allowed")
        clean: dict = {}
        if "noise" in entry:
            if entry["noise"] not in NOISE_UPPER:
                raise ValueError(f"words input: {name}: noise must be one of {list(NOISE_UPPER)}")
            clean["noise"] = entry["noise"]
        if "noise_testing" in entry:
            if entry["noise_testing"] not in NOTEBOOK_TESTING_WORDS:
                raise ValueError(f"words input: {name}: noise_testing must be one of {NOTEBOOK_TESTING_WORDS}")
            clean["noise_testing"] = entry["noise_testing"]
        if "review" in entry:
            if entry["review"] not in REVIEW_WORDS:
                raise ValueError(f"words input: {name}: review must be one of {REVIEW_WORDS}")
            clean["review"] = entry["review"]
        missed = entry.get("missed_scenarios", [])
        if not isinstance(missed, list) or not all(isinstance(x, str) for x in missed):
            raise ValueError(f"words input: {name}: missed_scenarios must be a list of scenario names")
        if [x for x in missed if x not in labels[name]]:
            raise ValueError(f"words input: {name}: missed_scenarios are not scenario labels of its fixture")
        clean["missed_scenarios"] = sorted(set(missed))
        out[name] = clean
    return out


def validate_fixture_run(data: object, fixture_labels_by_rule: dict[str, set[str]]) -> dict[str, dict]:
    if not isinstance(data, dict) or set(data) != {"fixtures"} or not isinstance(data["fixtures"], dict):
        raise ValueError("fixture run: top level must be exactly 'fixtures'")
    out = {}
    for rule, rec in data["fixtures"].items():
        if rule not in fixture_labels_by_rule:
            raise ValueError(f"fixture run: {rule!r} is not a fixture")
        if not isinstance(rec, dict) or set(rec) != {"status", "missing", "rule_sha", "fixture_sha"}:
            raise ValueError(f"fixture run: {rule}: only status, missing, rule_sha and fixture_sha are allowed")
        if rec["status"] not in ("pass", "fail"):
            raise ValueError(f"fixture run: {rule}: status must be pass or fail")
        miss = rec["missing"]
        if not isinstance(miss, list) or not all(isinstance(x, str) and x in fixture_labels_by_rule[rule] for x in miss):
            raise ValueError(f"fixture run: {rule}: missing must be scenario labels of that fixture")
        if not all(isinstance(rec[k], str) and SHA.fullmatch(rec[k]) for k in ("rule_sha", "fixture_sha")):
            raise ValueError(f"fixture run: {rule}: hashes must be 12 lowercase hex characters")
        out[rule] = {"status": rec["status"], "missing": sorted(set(miss)),
                     "rule_sha": rec["rule_sha"], "fixture_sha": rec["fixture_sha"]}
    return out


def load_words(path: Path = TESTED) -> tuple[dict, list[str]]:
    if not path.is_file():
        return {}, []
    data = yaml.safe_load(path.read_text()) or {}
    return (data.get("detections") or {}), list(data.get("in_progress") or [])


def load_runs(path: Path = RUNS) -> dict:
    if not path.is_file():
        return {}
    return (yaml.safe_load(path.read_text()) or {}).get("fixtures") or {}


def current_run(run: dict | None, rule_name: str) -> dict | None:
    """A record applies only to the exact rule and fixture files it was run against."""
    if run is None:
        return None
    now = TF.content_hashes(rule_name)
    if run["rule_sha"] != now["rule_sha"] or run["fixture_sha"] != now["fixture_sha"]:
        return None
    return run


# ---- the computation ----------------------------------------------------------------------------------------------
def depth_of(f: dict, words: dict | None, run: dict | None) -> str:
    if f["fixture"] is None:
        return "None"
    _, evasions, hits, misses = fixture_labels(f["fixture"])
    if hits < 1 or misses < 1 or run is None:
        return "None"
    if run["status"] == "fail":
        return "Basic"
    if not (hits >= 3 and evasions >= 1 and misses >= 2 and f["one_source"]):
        return "Basic"
    words = words or {}
    if words.get("noise_testing") == "extended" and words.get("review") == "independent":
        return "Comprehensive"
    return "Extended"


def scenarios_of(words: dict | None, run: dict | None) -> str:
    """'all documented', 'all but: <names>' or 'not yet tested'. All documented needs a recorded passing run."""
    if run is None:
        return SCENARIO_NONE
    missed = set(run["missing"]) | set((words or {}).get("missed_scenarios", []))
    if missed:
        return SCENARIO_PREFIX + ", ".join(sorted(missed))
    if run["status"] == "fail":
        return SCENARIO_NONE
    return SCENARIO_ALL


def tier_of(noise: str, depth: str, scenarios: str) -> str:
    if noise == "Noisy":
        return "D"
    if depth == "None":
        return "C"
    if depth == "Comprehensive" and scenarios == SCENARIO_ALL and noise in NOISE_UPPER \
            and NOISE_UPPER[noise] is not None and NOISE_UPPER[noise] <= TIER_A_LINE:
        return "A"
    return "B"


def build_all(root: Path = ROOT) -> dict[str, dict]:
    words, in_progress = load_words(root / "lakewatch" / "evidence" / "_tested.yaml")
    unknown = [d for d in in_progress if d not in detection_names(root)]
    if unknown:
        raise ValueError(f"in_progress names no detection: {unknown}")
    runs = load_runs(root / "lakewatch" / "evidence" / "_fixture_runs.yaml")
    out = {}
    for det, f in facts(root).items():
        w = words.get(det)
        run = current_run(runs.get(f["rule_name"]), f["rule_name"]) if f["rule_name"] else None
        noise = (w or {}).get("noise", "not yet tested")
        depth = depth_of(f, w, run)
        scen = scenarios_of(w, run)
        out[det] = {"noise": noise, "scenarios": scen, "depth": depth, "speed": speed_of(f["rule"]),
                    "tier": tier_of(noise, depth, scen),
                    "status": "full validation in progress" if det in in_progress else ""}
        assert out[det]["noise"] in NOISE_WORDS and out[det]["depth"] in DEPTH_WORDS
    return out


def stale_runs(root: Path = ROOT) -> list[str]:
    """Recorded runs whose hashes no longer match the rule or fixture; they count as missing until re-run."""
    runs = load_runs(root / "lakewatch" / "evidence" / "_fixture_runs.yaml")
    return [r for r in sorted(runs) if current_run(runs[r], r) is None]


def tiers(root: Path = ROOT) -> dict[str, str]:
    return {d: e["tier"] for d, e in build_all(root).items()}


def evidence_text(entry: dict) -> str:
    return json.dumps(entry, indent=2) + "\n"


def fidelity_writes(root: Path, tier_map: dict[str, str]) -> dict[Path, str]:
    """Files whose fidelity line must equal the tier: cwdf rules and every detection notebook."""
    out: dict[Path, str] = {}
    for path in sorted(RULES.glob("cwdf_*.yaml")):
        want = FIDELITY_FOR_TIER[tier_map[path.stem[len("cwdf_"):]]]
        new, n = _FID_LINE.subn(f"fidelity: {want}", path.read_text())
        if n != 1:
            raise ValueError(f"{path.name}: expected one fidelity line, found {n}")
        out[path] = new
    for nb in sorted((root / "base" / "detections").rglob("*.py")):
        want = NOTEBOOK_FIDELITY[FIDELITY_FOR_TIER[tier_map[nb.stem]]]
        new, n = _NB_FID_LINE.subn(lambda m: m.group(1) + want, nb.read_text())
        if n != 1:
            raise ValueError(f"{nb.name}: expected one dscc fidelity line, found {n}")
        out[nb] = new
    return out


def _merge_into(path: Path, header: str, body: dict, top: str, replace: bool) -> int:
    """Merge body into the top-level mapping of a committed file, by key; other top-level keys are kept."""
    data = (yaml.safe_load(path.read_text()) or {}) if path.is_file() else {}
    data[top] = TF.merge_by_key(data.get(top) or {}, body, replace)
    path.write_text(header + yaml.safe_dump(data, sort_keys=True))
    return len(data[top])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit 1 when an evidence file, a fidelity line or a run is stale")
    ap.add_argument("--import-words", type=Path, help="merge a noise words file (validated; its path is never written)")
    ap.add_argument("--fixture-run", type=Path, help="merge a try_fixtures --record file (validated)")
    ap.add_argument("--replace", action="store_true", help="with an import: overwrite instead of merging")
    a = ap.parse_args()
    root = ROOT
    fx = facts(root)
    labels = {d: (set(fixture_labels(f["fixture"])[0]) if f["fixture"] else set()) for d, f in fx.items()}

    if a.fixture_run and not a.check:
        rule_labels = {f["rule_name"]: labels[d] for d, f in fx.items() if f["rule_name"] and f["fixture"]}
        runs = validate_fixture_run(yaml.safe_load(a.fixture_run.read_text()), rule_labels)
        print(f"fixture runs: {_merge_into(RUNS, '', runs, 'fixtures', a.replace)} entries")
    if a.import_words and not a.check:
        clean = validate_words(yaml.safe_load(a.import_words.read_text()), labels)
        header = ("# Fixed words only: noise, noise_testing, review and missed scenario names per detection.\n"
                  "# in_progress lists the detections whose full validation is under way.\n"
                  "# Merged by build_evidence.py --import-words.\n")
        print(f"words: {_merge_into(TESTED, header, clean, 'detections', a.replace)} detection entries")

    built = build_all(root)
    tier_map = {d: e["tier"] for d, e in built.items()}
    if a.check:
        stale = [f"lakewatch/evidence/{d}.json" for d, e in built.items()
                 if not (EVIDENCE / f"{d}.json").is_file() or (EVIDENCE / f"{d}.json").read_text() != evidence_text(e)]
        stale += [f"fixture run out of date (re-run try_fixtures): {r}" for r in stale_runs(root)]
    else:
        stale = []
    for path, text in fidelity_writes(root, tier_map).items():
        if a.check:
            if path.read_text() != text:
                stale.append(str(path.relative_to(root)))
        elif path.read_text() != text:
            path.write_text(text)
    if a.check:
        for s in stale:
            print(f"stale: {s}")
        return 1 if stale else 0
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    for d, e in built.items():
        (EVIDENCE / f"{d}.json").write_text(evidence_text(e))
    for p in EVIDENCE.glob("*.json"):
        if p.stem not in built:
            p.unlink()
    counts = {t: sum(1 for e in built.values() if e["tier"] == t) for t in TIER_WORDS}
    print(f"wrote {len(built)} evidence files; tiers {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
