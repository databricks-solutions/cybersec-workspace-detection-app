# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml>=6"]
# ///
"""Compute each detection's public evidence fields and its tier, and derive fidelity from the tier.

    uv run lakewatch/tools/build_evidence.py                      # write lakewatch/evidence/*.json, sync fidelity
    uv run lakewatch/tools/build_evidence.py --check              # exit 1 when anything is stale
    uv run lakewatch/tools/build_evidence.py --import-words PATH # import the noise words file (validated), then build
    uv run lakewatch/tools/build_evidence.py --fixture-run PATH   # import a try_fixtures --record file (validated), then build

Public fields, per detection (lakewatch/evidence/<detection>.json). Every value is a word from a closed vocabulary below;
anything else fails the build:

    noise      Quiet | Low | Moderate | Elevated | Noisy | not yet tested           (alerts per workspace-day, noise testing)
    scenarios  all documented | all but: <scenario names> | not yet tested       (names come from the rule's own fixture)
    depth      None | Basic | Extended | Comprehensive                             (which kinds of test the rule has passed)
    speed      within about 2 h | within about a day | —                          (arithmetic: schedule + lookback)
    tier       A | B | C | D                                                      (computed here, never typed)
    status     "" | full validation in progress                                    (the shortlist; see _tested.yaml)

Depth (computed from the rule's fixture and the forms, plus the review words):
    None           no fixture (or a fixture without a must-fire or a must-not-fire case)
    Basic          at least one must-fire case and one must-not-fire case
    Extended       Basic, plus at least 3 must-fire cases including one evasion case, at least 2 must-not-fire cases,
                   and the Lakewatch, notebook and Genie forms proven equivalent (cwdf: check_family_equivalence.py
                   covers the rule; cwda: generated from the Genie function)
    Comprehensive  Extended, plus noise_testing "extended" and review "independent"

Tier (first match wins):
    D  noise band Noisy
    C  depth None
    A  depth Comprehensive, scenarios "all documented", noise at or under TIER_A_LINE
    B  everything else with fixtures (Basic/Extended, or Comprehensive with Elevated noise or a named miss)

Fidelity comes from the tier (never typed): A -> FIDELITY_HIGH, B -> FIDELITY_MEDIUM, C and D -> FIDELITY_INVESTIGATIVE.
This script writes that value into lakewatch/rules/cwdf_*.yaml and into the dscc header of every detection notebook
(high / medium / low). build_rules.py reads the same mapping for cwda_*.yaml. tests/test_evidence.py fails when a
hand-edited value disagrees with the tier.

Committed inputs (fixed words only; regeneration needs nothing outside this repository):
    lakewatch/evidence/_tested.yaml        noise / noise_testing / review / missed_scenarios per detection, plus in_progress
    lakewatch/evidence/_fixture_runs.yaml  per fixture: pass|fail and the scenario names whose must-fire cases did not show up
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
import impact  # noqa: E402,F401  (the class table; the tier does not depend on it)

RULES = ROOT / "lakewatch" / "rules"
FIXTURES = ROOT / "lakewatch" / "tests" / "fixtures"
DETECTIONS = ROOT / "base" / "detections"
EVIDENCE = ROOT / "lakewatch" / "evidence"
TESTED = EVIDENCE / "_tested.yaml"
RUNS = EVIDENCE / "_fixture_runs.yaml"

# ---- the one line ------------------------------------------------------------------------------------------------
TIER_A_LINE = 0.5   # alerts per workspace-day in noise testing; a noise band at or under this line can be Tier A
TIER_D_LINE = 1.0   # above this, Noisy: Tier D, listed but never enabled by default

# ---- closed vocabularies -----------------------------------------------------------------------------------------
NOISE_UPPER = {"Quiet": 0.1, "Low": 0.25, "Moderate": 0.5, "Elevated": 1.0, "Noisy": None}
NOISE_WORDS = tuple(NOISE_UPPER) + ("not yet tested",)
NOISE_RANK = {w: i for i, w in enumerate(NOISE_UPPER)}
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
SCENARIO_NAME = re.compile(r"[a-z]+(?:-[a-z]+)*")  # letters and hyphens only: no digits, no free text

FIDELITY_FOR_TIER = {"A": "FIDELITY_HIGH", "B": "FIDELITY_MEDIUM", "C": "FIDELITY_INVESTIGATIVE",
                     "D": "FIDELITY_INVESTIGATIVE"}
NOTEBOOK_FIDELITY = {"FIDELITY_HIGH": "high", "FIDELITY_MEDIUM": "medium", "FIDELITY_INVESTIGATIVE": "low"}
LABEL_KEYS = ("scenario", "evasion")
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


def _rule_detection(path: Path, rule: dict) -> str:
    src = (rule.get("annotations") or {}).get("source_notebook")
    if src:  # cwda_*: generated from a notebook
        return Path(src).stem
    return rule["rule_name"][len("cwdf_"):]  # cwdf_*: the rule is the source; its name is the detection name


def facts(root: Path = ROOT) -> dict[str, dict]:
    """detection -> {rule (dict or None), rule_name, fixture (Path or None), equivalent (bool)}."""
    out = {d: {"rule": None, "rule_name": None, "fixture": None, "equivalent": False} for d in detection_names(root)}
    tools = root / "lakewatch" / "tools"
    for path in sorted((root / "lakewatch" / "rules").glob("cwd*_*.yaml")):
        rule = yaml.safe_load(path.read_text())
        det = _rule_detection(path, rule)
        if det not in out:
            raise ValueError(f"{path.name}: no detection notebook named {det}")
        fx = root / "lakewatch" / "tests" / "fixtures" / f"{rule['rule_name']}.yaml"
        ann = rule.get("annotations") or {}
        if rule["rule_name"].startswith("cwdf_"):
            equivalent = (tools / "check_family_equivalence.py").is_file()
        else:
            equivalent = bool(ann.get("source_function"))
        out[det].update(rule=rule, rule_name=rule["rule_name"], fixture=fx if fx.is_file() else None,
                        equivalent=equivalent)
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


# ---- words inputs (validated) -------------------------------------------------------------------------------------
def validate_words(data: object, labels: dict[str, set[str]]) -> dict[str, dict]:
    """The noise words file: {detections: {name: {noise, noise_testing, review, missed_scenarios}}}.

    Every value must be a fixed word; missed scenario names must be scenario labels of that detection's own fixture.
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
        bad = [x for x in missed if x not in labels[name]]
        if bad:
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
        if not isinstance(rec, dict) or set(rec) != {"status", "missing"}:
            raise ValueError(f"fixture run: {rule}: only status and missing are allowed")
        if rec["status"] not in ("pass", "fail"):
            raise ValueError(f"fixture run: {rule}: status must be pass or fail")
        miss = rec["missing"]
        if not isinstance(miss, list) or not all(isinstance(x, str) and x in fixture_labels_by_rule[rule] for x in miss):
            raise ValueError(f"fixture run: {rule}: missing must be scenario labels of that fixture")
        out[rule] = {"status": rec["status"], "missing": sorted(set(miss))}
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


# ---- the computation ----------------------------------------------------------------------------------------------
def depth_of(f: dict, entry: dict | None) -> str:
    if f["fixture"] is None:
        return "None"
    _, evasions, hits, misses = fixture_labels(f["fixture"])
    if hits < 1 or misses < 1:
        return "None"
    extended = hits >= 3 and evasions >= 1 and misses >= 2 and f["equivalent"]
    if not extended:
        return "Basic"
    entry = entry or {}
    if entry.get("noise_testing") == "extended" and entry.get("review") == "independent":
        return "Comprehensive"
    return "Extended"


def scenarios_of(f: dict, entry: dict | None, run: dict | None) -> str:
    """'all documented', 'all but: <names>' or 'not yet tested'.

    Missed names are the union of the scenario record and the committed fixture-run record. With no record
    of either, the scenarios are not yet tested. A failing fixture with no named miss cannot claim coverage either.
    """
    words_tested = entry is not None and "missed_scenarios" in entry
    if run is None and not words_tested:
        return SCENARIO_NONE
    if run is not None and run["status"] == "fail" and not run["missing"]:
        return SCENARIO_NONE
    missed = set((run or {}).get("missing", [])) | set((entry or {}).get("missed_scenarios", []))
    if not missed:
        return SCENARIO_ALL
    return SCENARIO_PREFIX + ", ".join(sorted(missed))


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
    fx = facts(root)
    out = {}
    for det, f in fx.items():
        entry = words.get(det)
        run = runs.get(f["rule_name"]) if f["rule_name"] else None
        noise = (entry or {}).get("noise", "not yet tested")
        depth = depth_of(f, entry)
        scen = scenarios_of(f, entry, run)
        tier = tier_of(noise, depth, scen)
        out[det] = {"noise": noise, "scenarios": scen, "depth": depth, "speed": speed_of(f["rule"]),
                    "tier": tier, "status": "full validation in progress" if det in in_progress else ""}
        assert out[det]["noise"] in NOISE_WORDS and out[det]["depth"] in DEPTH_WORDS
    return out


def tiers(root: Path = ROOT) -> dict[str, str]:
    return {d: e["tier"] for d, e in build_all(root).items()}


def evidence_text(entry: dict) -> str:
    return json.dumps(entry, indent=2) + "\n"


def fidelity_writes(root: Path, tier_map: dict[str, str]) -> dict[Path, str]:
    """Files whose fidelity line must equal the tier: cwdf rules and every detection notebook."""
    out: dict[Path, str] = {}
    for path in sorted(RULES_DIR(root).glob("cwdf_*.yaml")):
        det = path.stem[len("cwdf_"):]
        want = FIDELITY_FOR_TIER[tier_map[det]]
        text = path.read_text()
        new, n = _FID_LINE.subn(f"fidelity: {want}", text)
        if n != 1:
            raise ValueError(f"{path.name}: expected one fidelity line, found {n}")
        out[path] = new
    for nb in sorted((root / "base" / "detections").rglob("*.py")):
        det = nb.stem
        text = nb.read_text()
        want = NOTEBOOK_FIDELITY[FIDELITY_FOR_TIER[tier_map[det]]]
        new, n = _NB_FID_LINE.subn(lambda m: m.group(1) + want, text)
        if n != 1:
            raise ValueError(f"{nb.name}: expected one dscc fidelity line, found {n}")
        out[nb] = new
    return out


def RULES_DIR(root: Path) -> Path:
    return root / "lakewatch" / "rules"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit 1 when an evidence file or a fidelity line is stale")
    ap.add_argument("--import-words", type=Path, help="noise words file (validated; the path is never written)")
    ap.add_argument("--fixture-run", type=Path, help="try_fixtures --record output (validated)")
    a = ap.parse_args()
    root = ROOT
    fx = facts(root)
    labels = {d: (set(fixture_labels(f["fixture"])[0]) if f["fixture"] else set()) for d, f in fx.items()}

    if a.fixture_run:
        rule_labels = {f["rule_name"]: labels[d] for d, f in fx.items() if f["rule_name"] and f["fixture"]}
        runs = validate_fixture_run(yaml.safe_load(a.fixture_run.read_text()), rule_labels)
        if not a.check:
            RUNS.write_text(yaml.safe_dump({"fixtures": runs}, sort_keys=True))
            print(f"wrote {len(runs)} fixture-run records")
    if a.import_words:
        clean = validate_words(yaml.safe_load(a.import_words.read_text()), labels)
        _, in_progress = load_words(TESTED)
        if not a.check:
            TESTED.write_text(
                "# Fixed words only: noise, noise_testing, review and missed scenario names per detection. in_progress lists\n"
                "# the detections whose full validation is under way. Written by build_evidence.py --import-words.\n"
                + yaml.safe_dump({"detections": clean, "in_progress": in_progress}, sort_keys=True))
            print(f"wrote {len(clean)} detection records")

    built = build_all(root)
    tier_map = {d: e["tier"] for d, e in built.items()}
    stale = []
    for d, e in built.items():
        p = EVIDENCE / f"{d}.json"
        if not a.check:
            continue
        if not p.is_file() or p.read_text() != evidence_text(e):
            stale.append(f"lakewatch/evidence/{d}.json")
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
    extra = [p for p in EVIDENCE.glob("*.json") if p.stem not in built]
    for p in extra:
        p.unlink()
    counts = {t: sum(1 for e in built.values() if e["tier"] == t) for t in TIER_WORDS}
    print(f"wrote {len(built)} evidence files; tiers {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
