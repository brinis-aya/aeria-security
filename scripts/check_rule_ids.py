"""Check the ids of the Wazuh rules: 100700-100799 (range reserved for Aeria), each one used once.

    python scripts/check_rule_ids.py [rules.xml ...]      # default: wazuh/rules/*.xml

Needs neither Docker nor Wazuh. Exit code 1 if a problem is found.
"""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIRST, LAST = 100700, 100799


def check(files: list[Path]) -> tuple[int, list[str]]:
    """Return the number of rules read and the problems found, duplicates across files included."""
    count, problems, seen = 0, [], {}
    for f in files:
        try:
            # a Wazuh file may hold several top-level <group>: it needs a root element to be parsed
            root = ET.fromstring(f"<root>{f.read_text(encoding='utf-8')}</root>")
        except (OSError, UnicodeDecodeError, ET.ParseError) as e:
            problems.append(f"{f.name}: unreadable ({e})")
            continue
        for rule in root.iter("rule"):
            count += 1
            raw = rule.get("id", "")
            if not (raw.isascii() and raw.isdigit()):
                problems.append(f"{f.name}: missing or invalid rule id {raw!r}")
                continue
            rule_id = int(raw)
            if not FIRST <= rule_id <= LAST:
                problems.append(f"{f.name}: rule {rule_id} is outside {FIRST}-{LAST}")
            if rule_id in seen:
                problems.append(f"{f.name}: rule {rule_id} is already defined in {seen[rule_id]}")
            seen.setdefault(rule_id, f.name)
    if not count:
        problems.append("no rule found")
    return count, problems


def main() -> None:
    files = [Path(a) for a in sys.argv[1:]] or sorted((ROOT / "wazuh/rules").glob("*.xml"))
    count, problems = check(files)
    for p in problems:
        print("FAIL ", p)
    print(f"{count} rules in {len(files)} file(s), {len(problems)} problem(s)")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
