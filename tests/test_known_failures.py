import os
from pathlib import Path
import unittest

from known_failures import PLACEHOLDER


def test_cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from test_cases(item)
        else:
            yield item


class KnownFailureTests(unittest.TestCase):
    def test_documented_issues_match_discovered_markers(self):
        directory = Path(__file__).resolve().parent
        doc = (directory / "EXPECTED-FAILURES.md").read_text(encoding="utf-8")
        documented = {}
        for line in doc.splitlines():
            if not line.startswith("| `"):
                continue
            test_id, case, issue, observed, removal = (part.strip() for part in line.strip("|").split("|"))
            test_id, issue = test_id.strip("`"), issue.strip("`")
            self.assertTrue(case and observed and removal, line)
            self.assertRegex(issue, f"^{PLACEHOLDER.pattern}$")
            self.assertNotIn(test_id, documented, f"duplicate row for {test_id}")
            documented[test_id] = issue

        decorated = {}
        markers_enabled = os.environ.get("GHM_XFAIL_OFF") != "1"
        loader = unittest.TestLoader()
        suite = loader.discover(str(directory))
        self.assertEqual(loader.errors, [])
        for test in test_cases(suite):
            method = getattr(test, test.id().rsplit(".", 1)[-1])
            issue = getattr(method, "__ghm_known_red__", None)
            has_marker = bool(getattr(method, "__unittest_expecting_failure__", False))
            self.assertEqual(has_marker, markers_enabled and issue is not None, test.id())
            if issue is not None:
                decorated[test.id()] = issue
        self.assertDictEqual(documented, decorated)
