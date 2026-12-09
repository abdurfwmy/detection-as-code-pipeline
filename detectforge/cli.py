"""Command line interface.

    python -m detectforge validate rules/
    python -m detectforge test rules/
    python -m detectforge scan rules/ samples/events.jsonl
    python -m detectforge coverage rules/
"""
import argparse
import json
import sys

from .coverage import to_markdown
from .rule import RuleError, load_rules, run_tests

LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def cmd_validate(rules, _args):
    print(f"OK: {len(rules)} rules are valid")
    return 0


def cmd_test(rules, _args):
    failures = []
    for r in rules:
        problems = run_tests(r)
        failures += problems
        n = len(r.tests["should_match"]) + len(r.tests["should_not_match"])
        print(f"{'FAIL' if problems else 'PASS'}  {r.id}  {r.title}  ({n} cases)")
    print(f"\n{len(rules) - len({f.split()[0] for f in failures})}/{len(rules)} rules pass")
    for f in failures:
        print("  -", f)
    return 1 if failures else 0


def read_events(path):
    with open(path) as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if line:
                try:
                    yield n, json.loads(line)
                except json.JSONDecodeError:
                    print(f"skipping line {n}: not valid JSON", file=sys.stderr)


def cmd_scan(rules, args):
    hits, total = [], 0
    for n, event in read_events(args.events):
        total += 1
        for r in rules:
            if r.matches(event):
                hits.append((n, r, event))
    hits.sort(key=lambda h: (LEVEL_ORDER[h[1].level], h[0]))
    if args.json:
        print(json.dumps([{"line": n, "rule": r.id, "title": r.title, "level": r.level,
                           "techniques": r.techniques} for n, r, _ in hits], indent=2))
        return 0
    print(f"Scanned {total} events with {len(rules)} rules: {len(hits)} detections\n")
    for n, r, ev in hits:
        detail = ev.get("CommandLine") or ev.get("TargetUserName") or ev.get("SourceImage") or ""
        print(f"[{r.level.upper():<8}] {r.id} {r.title}  (line {n})")
        print(f"   {', '.join(r.techniques)} | {detail}")
    return 0


def cmd_coverage(rules, _args):
    print(to_markdown(rules))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="detectforge")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("validate", "test", "coverage"):
        sub.add_parser(name).add_argument("rules")
    scan = sub.add_parser("scan")
    scan.add_argument("rules")
    scan.add_argument("events")
    scan.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        rules = load_rules(args.rules)
    except RuleError as e:
        print(f"INVALID: {e}", file=sys.stderr)
        return 2
    return {"validate": cmd_validate, "test": cmd_test, "scan": cmd_scan, "coverage": cmd_coverage}[args.cmd](rules, args)


if __name__ == "__main__":
    sys.exit(main())
