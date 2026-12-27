#!/usr/bin/env python3
"""Run detection rule tests: positives must fire, negatives must not."""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ["title", "id", "status", "description", "logsource", "detection", "level"]


def match_field(event, field_expr, expected):
    field, _, modifier = field_expr.partition("|")
    actual = event.get(field)
    if actual is None:
        return False
    actual = str(actual)
    values = expected if isinstance(expected, list) else [expected]
    for value in values:
        value = str(value)
        if modifier == "contains" and value in actual:
            return True
        if modifier == "endswith" and actual.endswith(value):
            return True
        if modifier == "startswith" and actual.startswith(value):
            return True
        if modifier == "" and actual == value:
            return True
    return False


def rule_fires(rule, event):
    selection = rule["detection"]["selection"]
    return all(match_field(event, f, v) for f, v in selection.items())


def main():
    failures = 0
    for test_file in sorted((ROOT / "tests").glob("*.json")):
        spec = json.loads(test_file.read_text())
        rule = yaml.safe_load((ROOT / spec["rule"]).read_text())
        missing = [f for f in REQUIRED if f not in rule]
        if missing:
            print(f"FAIL {rule.get('title', spec['rule'])}: missing fields {missing}")
            failures += 1
            continue
        for event in spec["positive"]:
            if not rule_fires(rule, event):
                print(f"FAIL {rule['title']}: positive event did not fire: {event}")
                failures += 1
        for event in spec["negative"]:
            if rule_fires(rule, event):
                print(f"FAIL {rule['title']}: negative event fired: {event}")
                failures += 1
        print(f"checked {rule['title']}: {len(spec['positive'])} positive, {len(spec['negative'])} negative")
    if failures:
        print(f"{failures} failure(s)")
        sys.exit(1)
    print("all detection tests passed")


if __name__ == "__main__":
    main()
