import copy
import json
import pathlib

import pytest
import yaml

from detectforge import condition as cond
from detectforge.cli import main as cli
from detectforge.matcher import field_matches, selection_matches
from detectforge.rule import RuleError, load_rules, parse_rule, run_tests

ROOT = pathlib.Path(__file__).parent.parent
RULES = ROOT / "rules"


# ---- matcher -------------------------------------------------------------
def test_matching_is_case_insensitive():
    assert field_matches({"Image": "C:\\X\\PowerShell.EXE"}, "Image|endswith", "\\powershell.exe")


def test_contains_all_needs_every_value():
    ev = {"CommandLine": "certutil -urlcache http://x"}
    assert field_matches(ev, "CommandLine|contains|all", ["-urlcache", "http"])
    assert not field_matches(ev, "CommandLine|contains|all", ["-urlcache", "ftp"])


def test_list_values_are_or():
    assert field_matches({"EventID": 10}, "EventID", [1, 10])


def test_regex_modifier():
    assert field_matches({"CommandLine": "a.exe -ENC abc"}, "CommandLine|re", r"-enc\s+\w+")


def test_missing_field_does_not_match():
    assert not field_matches({}, "Image|endswith", "x")


def test_list_of_mappings_is_or():
    sel = [{"A": 1}, {"B": 2}]
    assert selection_matches({"B": 2}, sel) and not selection_matches({"C": 3}, sel)


def test_unknown_modifier_rejected():
    with pytest.raises(ValueError):
        field_matches({"A": "x"}, "A|bogus", "x")


# ---- condition parser ----------------------------------------------------
NAMES = ["sel_a", "sel_b", "filter"]


def ev(text, **results):
    return cond.evaluate(cond.parse(text, NAMES), results)


def test_and_or_not_precedence():
    r = dict(sel_a=True, sel_b=False, filter=True)
    assert ev("sel_a or sel_b and filter", **r)        # and binds tighter than or
    assert not ev("(sel_a or sel_b) and not filter", **r)


def test_one_of_and_all_of_wildcards():
    r = dict(sel_a=True, sel_b=False, filter=False)
    assert ev("1 of sel_*", **r) and not ev("all of sel_*", **r) and ev("1 of them", **r)


@pytest.mark.parametrize("bad", ["sel_a and", "(sel_a", "nope", "1 of zzz*", "sel_a sel_b"])
def test_bad_conditions_raise(bad):
    with pytest.raises(cond.ConditionError):
        cond.parse(bad, NAMES)


# ---- rule validation -----------------------------------------------------
def good_rule():
    return yaml.safe_load((RULES / "DF-010_mshta_remote.yml").read_text())


def test_missing_field_is_reported():
    d = good_rule(); del d["tests"]
    with pytest.raises(RuleError, match="missing field"):
        parse_rule(d, "x.yml")


def test_rule_without_attack_technique_is_rejected():
    d = good_rule(); d["tags"] = ["attack.execution"]
    with pytest.raises(RuleError, match="technique"):
        parse_rule(d)


def test_rule_without_negative_test_is_rejected():
    d = good_rule(); d["tests"]["should_not_match"] = []
    with pytest.raises(RuleError, match="should_not_match"):
        parse_rule(d)


def test_condition_naming_unknown_selection_is_rejected():
    d = good_rule(); d["detection"]["condition"] = "selection_img and ghost"
    with pytest.raises(RuleError, match="ghost"):
        parse_rule(d)


def test_bad_level_is_rejected():
    d = good_rule(); d["level"] = "scary"
    with pytest.raises(RuleError, match="level"):
        parse_rule(d)


def test_a_broken_rule_test_is_caught():
    d = copy.deepcopy(good_rule())
    d["tests"]["should_match"] = [{"Image": "C:\\Windows\\notepad.exe", "CommandLine": "x"}]
    assert run_tests(parse_rule(d))


# ---- the shipped rules ---------------------------------------------------
def test_every_shipped_rule_loads_and_passes_its_own_tests():
    rules = load_rules(RULES)
    assert len(rules) >= 10
    assert [f for r in rules for f in run_tests(r)] == []


def test_rule_ids_are_unique():
    ids = [r.id for r in load_rules(RULES)]
    assert len(ids) == len(set(ids))


def scan(name):
    rules = load_rules(RULES)
    events = [json.loads(l) for l in (ROOT / "samples" / name).read_text().splitlines() if l.strip()]
    return [(i, r.id) for i, e in enumerate(events) for r in rules if r.matches(e)]


def test_attack_scenario_detected_and_benign_is_silent():
    hits = scan("attack_scenario.jsonl")
    assert len({rid for _, rid in hits}) == 10
    assert scan("benign_baseline.jsonl") == []


# ---- CLI -----------------------------------------------------------------
def test_cli_commands(capsys):
    assert cli(["validate", str(RULES)]) == 0
    assert cli(["test", str(RULES)]) == 0
    assert cli(["scan", str(RULES), str(ROOT / "samples/attack_scenario.jsonl")]) == 0
    assert "10 detections" in capsys.readouterr().out
    assert cli(["coverage", str(RULES)]) == 0


def test_cli_reports_invalid_rules(tmp_path, capsys):
    (tmp_path / "bad.yml").write_text("id: X\n")
    assert cli(["validate", str(tmp_path)]) == 2
    assert "INVALID" in capsys.readouterr().err
