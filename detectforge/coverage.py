"""Build an ATT&CK coverage table from the rules."""
from collections import defaultdict

TACTIC_ORDER = ["initial_access", "execution", "persistence", "privilege_escalation", "defense_evasion",
                "credential_access", "discovery", "lateral_movement", "collection",
                "command_and_control", "exfiltration", "impact"]


def by_tactic(rules):
    table = defaultdict(list)
    for r in rules:
        for tactic in r.tactics:
            table[tactic].append(r)
    return table


def to_markdown(rules):
    table = by_tactic(rules)
    lines = ["| Tactic | Rules |", "|---|---|"]
    for tactic in TACTIC_ORDER:
        if tactic in table:
            rs = table[tactic]
            ids = ", ".join(r.id for r in rs)
            lines.append(f"| {tactic.replace('_', ' ').title()} | {ids} |")
    missing = [t.replace("_", " ").title() for t in TACTIC_ORDER if t not in table]
    lines += ["", f"**{len(rules)} rules, {len({t for r in rules for t in r.techniques})} technique IDs, "
                  f"{len(table)} of {len(TACTIC_ORDER)} tactics.**"]
    if missing:
        lines.append(f"Not yet covered: {', '.join(missing)}.")
    return "\n".join(lines)
