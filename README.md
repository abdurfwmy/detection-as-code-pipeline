# DetectForge: detection-as-code for Sigma-style rules

[![detection-ci](https://github.com/abdurfwmy/detection-as-code-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/abdurfwmy/detection-as-code-pipeline/actions/workflows/ci.yml)

Detection rules are written as YAML, mapped to MITRE ATT&CK, **carry their own test cases**, and are checked automatically on every commit. This is how detection engineering teams keep rules from silently breaking, and it is the workflow this project demonstrates.

```
rules/*.yml ──▶ validate ──▶ run embedded tests ──▶ replay sample logs ──▶ ATT&CK coverage report
                              (CI fails if a rule stops matching its attack
                               or starts matching normal activity)
```

## A rule

```yaml
id: DF-006
title: Volume shadow copies deleted
level: critical
tags: [attack.impact, attack.t1490]
detection:
  selection_vss:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all: ['delete', 'shadows']
  selection_bcd:
    Image|endswith: '\bcdedit.exe'
    CommandLine|contains: 'recoveryenabled no'
  condition: 1 of selection_*
tests:
  should_match:     [ ...events that must alert... ]
  should_not_match: [ ...normal events that must stay quiet... ]
```

A rule is rejected if it has no ATT&CK technique tag, no positive **and** negative test, an invalid level, or a condition that names a selection that does not exist.

## Commands

```bash
pip install -r requirements.txt
python -m detectforge validate rules/                       # structure and conditions
python -m detectforge test rules/                           # each rule's embedded tests
python -m detectforge scan rules/ samples/attack_scenario.jsonl
python -m detectforge coverage rules/                       # ATT&CK coverage table
python -m pytest -q                                         # 25 tests
```

## What is implemented

- Sigma-style detection logic: field modifiers `contains`, `startswith`, `endswith`, `re`, `all`; selections as AND maps or OR lists; case-insensitive matching.
- A condition parser with `and`, `or`, `not`, parentheses and `1 of` / `all of` with wildcards (`1 of selection_*`, `all of them`), written as a small recursive-descent parser.
- Clear errors for broken rules, so a typo fails CI instead of silently never matching.

## Rules and coverage

| Tactic | Rules |
|---|---|
| Execution | DF-001, DF-003, DF-005, DF-010 |
| Persistence | DF-003, DF-008 |
| Privilege Escalation | DF-008 |
| Defense Evasion | DF-001, DF-004, DF-007, DF-010 |
| Credential Access | DF-002 |
| Discovery | DF-009 |
| Command And Control | DF-004 |
| Impact | DF-006 |

**10 rules, 15 technique IDs, 8 of 12 tactics.**
Not yet covered: Initial Access, Lateral Movement, Collection, Exfiltration.

## Replay results

| Sample | Events | Detections |
|---|---|---|
| `attack_scenario.jsonl` (macro, PowerShell, credential dump, persistence, log clearing) | 11 | 10, one per rule |
| `benign_baseline.jsonl` (normal admin and user activity, including near misses) | 15 | **0** |

The benign file deliberately contains look-alikes (an encoded command from a management tool, a LSASS read by Defender, a non-admin group change) to check the filters work.

## Limits

- Supports a practical **subset** of Sigma, not the full specification (no `near`/timeframe aggregation, no field-mapping backends).
- Rules are tested against small synthetic events, not production telemetry, so false-positive rates on a real network are unknown.
- Events are flat JSON records (Sysmon or Windows event fields).
