"""Load, validate and run rules."""
import pathlib
from dataclasses import dataclass, field

import yaml

from . import condition as cond
from .matcher import selection_matches, split_field

LEVELS = ("informational", "low", "medium", "high", "critical")
REQUIRED = ("id", "title", "description", "level", "tags", "detection", "tests")


@dataclass
class Rule:
    id: str
    title: str
    description: str
    level: str
    tags: list
    detection: dict
    tests: dict
    tree: tuple
    path: str = ""
    falsepositives: list = field(default_factory=list)

    @property
    def techniques(self):
        return sorted(t.split(".", 1)[1].upper() for t in self.tags if t.lower().startswith("attack.t"))

    @property
    def tactics(self):
        return sorted(t.split(".", 1)[1] for t in self.tags
                      if t.lower().startswith("attack.") and not t.lower().startswith("attack.t1"))

    def matches(self, event):
        selections = {k: v for k, v in self.detection.items() if k != "condition"}
        results = {name: selection_matches(event, sel) for name, sel in selections.items()}
        return cond.evaluate(self.tree, results)


class RuleError(ValueError):
    pass


def parse_rule(data, path=""):
    """Validate a rule dict and build a Rule. Raises RuleError with a clear message."""
    if not isinstance(data, dict):
        raise RuleError(f"{path}: rule must be a mapping")
    missing = [k for k in REQUIRED if k not in data]
    if missing:
        raise RuleError(f"{path}: missing field(s): {', '.join(missing)}")
    if data["level"] not in LEVELS:
        raise RuleError(f"{path}: level must be one of {', '.join(LEVELS)}")
    if not any(str(t).lower().startswith("attack.t1") for t in data["tags"]):
        raise RuleError(f"{path}: needs an attack.tXXXX technique tag")
    det = data["detection"]
    if not isinstance(det, dict) or "condition" not in det:
        raise RuleError(f"{path}: detection needs a 'condition'")
    names = [k for k in det if k != "condition"]
    try:
        for name in names:
            sel = det[name]
            for item in (sel if isinstance(sel, list) else [sel]):
                for key in item:
                    split_field(key)
        tree = cond.parse(str(det["condition"]), names)
    except (cond.ConditionError, ValueError, TypeError, AttributeError) as e:
        raise RuleError(f"{path}: {e}") from e
    tests = data["tests"]
    if not (tests.get("should_match") and tests.get("should_not_match")):
        raise RuleError(f"{path}: tests need at least one should_match and one should_not_match event")
    return Rule(id=str(data["id"]), title=data["title"], description=data["description"],
                level=data["level"], tags=[str(t) for t in data["tags"]], detection=det,
                tests=tests, tree=tree, path=str(path),
                falsepositives=data.get("falsepositives", []))


def load_rules(directory):
    rules, ids = [], set()
    for p in sorted(pathlib.Path(directory).rglob("*.yml")):
        rule = parse_rule(yaml.safe_load(p.read_text()), p.name)
        if rule.id in ids:
            raise RuleError(f"{p.name}: duplicate rule id {rule.id}")
        ids.add(rule.id)
        rules.append(rule)
    return rules


def run_tests(rule):
    """Return a list of failure strings (empty means the rule's tests pass)."""
    failures = []
    for i, ev in enumerate(rule.tests["should_match"]):
        if not rule.matches(ev):
            failures.append(f"{rule.id} should_match[{i}] did NOT match")
    for i, ev in enumerate(rule.tests["should_not_match"]):
        if rule.matches(ev):
            failures.append(f"{rule.id} should_not_match[{i}] matched (false positive)")
    return failures
