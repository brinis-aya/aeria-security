"""Unit tests of check_rule_ids.py: python scripts/test_check_rule_ids.py"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from check_rule_ids import check


def group(*ids: object) -> str:
    return '<group name="t,">' + "".join(f'<rule id="{i}" level="3"/>' for i in ids) + "</group>"


class CheckRuleIds(unittest.TestCase):
    def problems(self, *contents: str) -> list[str]:
        with tempfile.TemporaryDirectory() as d:
            files = [Path(d) / f"{n}.xml" for n in range(len(contents))]
            for f, text in zip(files, contents):
                f.write_text(text, encoding="utf-8")
            return check(files)[1]

    def assert_problem(self, expected: str, *contents: str) -> None:
        problems = self.problems(*contents)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(expected, problems[0])

    def test_range_limits_are_included(self):
        self.assertEqual(self.problems(group(100700, 100799)), [])

    def test_several_top_level_groups(self):
        self.assertEqual(self.problems("<!-- c -->" + group(100700) + group(100701)), [])

    def test_out_of_range(self):
        self.assert_problem("100699 is outside", group(100699))
        self.assert_problem("100800 is outside", group(100800))

    def test_duplicate_in_one_file(self):
        self.assert_problem("100701 is already defined", group(100701, 100701))

    def test_duplicate_across_files(self):
        self.assert_problem("1.xml: rule 100701 is already defined in 0.xml", group(100701), group(100701))

    def test_missing_or_invalid_id(self):
        self.assert_problem("invalid rule id ''", group(100700) + '<rule level="3"/>')
        self.assert_problem("invalid rule id '1007x1'", group("1007x1", 100700))

    def test_malformed_xml(self):
        self.assert_problem("unreadable", group(100700), "<group>")

    def test_no_rule_is_a_failure(self):
        self.assert_problem("no rule found", '<group name="t,"></group>')
        self.assert_problem("no rule found")


if __name__ == "__main__":
    unittest.main()
