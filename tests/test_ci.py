"""Exercise the checked-in CI commands and the endpoint audit without a CI runner."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

from audit_endpoints import audit_sources, read_sources
from support import ROOT


CUTOFF = 1796860799


def ci_step(name):
    lines = (ROOT / ".github/workflows/ci.yml").read_text().splitlines()
    marker = "      - name: " + name
    start = lines.index(marker) + 1
    run = lines.index("        run: |", start) + 1
    stop = next((i for i in range(run, len(lines)) if lines[i].startswith("      - ")), len(lines))
    return textwrap.dedent("\n".join(lines[run:stop])) + "\n"


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tree = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin = self.tree / "bin"
        self.bin.mkdir()
        (self.bin / "python").symlink_to(sys.executable)
        self.date = self.bin / "date"
        self.date.write_text('#!/bin/sh\n[ "$*" = "-u +%s" ] || exit 2\nprintf "%s\\n" "$TEST_EPOCH"\n')
        self.date.chmod(0o755)

    def run_step(self, name, when=CUTOFF):
        return subprocess.run(["bash", "-c", ci_step(name)], cwd=self.tree,
                              env={"PATH": str(self.bin) + ":" + os.defpath,
                                   "TEST_EPOCH": str(when), "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C"},
                              capture_output=True, text=True, timeout=8)

    def assert_step(self, name, expected, output, when=CUTOFF):
        result = self.run_step(name, when)
        transcript = result.stdout + result.stderr
        self.assertEqual(result.returncode, expected, transcript)
        self.assertIn(output, transcript)

    def test_W1_W2_absent_tests_dir_only_passes_during_grace(self):
        for name in ("Unit tests (offline, stdlib only)", "Static audit (endpoint table)"):
            for when, expected, output in ((CUTOFF - 1, 0, "grace until"), (CUTOFF, 0, "grace until"),
                                           (CUTOFF + 1, 1, "missing after the grace period")):
                with self.subTest(step=name, epoch=when):
                    self.assert_step(name, expected, output, when)

    def test_W1_empty_suite_fails_discovery(self):
        (self.tree / "tests").mkdir()
        self.assert_step("Unit tests (offline, stdlib only)", 5, "Ran 0 tests")

    def test_W2_suite_requires_audit_and_runs_both_when_present(self):
        tests = self.tree / "tests"
        tests.mkdir()
        (tests / "test_fixture.py").write_text(
            "import unittest\n\nclass Fixture(unittest.TestCase):\n    def test_marker(self):\n        pass\n"
        )
        self.assert_step("Static audit (endpoint table)", 1, "audit_endpoints.py is missing")
        (tests / "audit_endpoints.py").write_text('print("audit marker")\n')
        self.assert_step("Unit tests (offline, stdlib only)", 0, "test_marker", CUTOFF + 1)
        self.assert_step("Static audit (endpoint table)", 0, "audit marker", CUTOFF + 1)

    def test_K6_checked_in_lint_rejects_exec_capabilities(self):
        package = self.tree / "ghminter"
        shutil.copytree(ROOT / "ghminter", package, ignore=shutil.ignore_patterns("__pycache__"))
        target = package / "minter.py"
        original = target.read_text()
        step = "Keyed side never execs (AST lint)"
        baseline = self.run_step(step)
        self.assertEqual(baseline.returncode, 0, baseline.stdout + baseline.stderr)
        # The step parses but never executes the inert function bodies.
        statements = (
            "import subprocess", "from subprocess import run", "import  subprocess",
            "import os, subprocess", "import json, subprocess as runner",
            'import os; os.system("")', "import pty; pty.spawn([])", 'exec("pass")',
            '__import__("subprocess")', 'import os; os.execvp("", [])', "import multiprocessing",
            "from os import system", "import importlib", 'getattr(object(), "va" + "lue")',
        )
        for statement in statements:
            with self.subTest(statement=statement):
                target.write_text(original + "\n\ndef fixture():\n    " + statement + "\n")
                result = self.run_step(step)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertRegex(result.stdout, r"RED ghminter/minter\.py:\d+")


class EndpointAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = read_sources(ROOT / "ghminter")

    def test_T16_K5_audit_accepts_real_tree(self):
        self.assertEqual(audit_sources(self.sources), [])

    def test_Q4_endpoint_audit_rejects_28_source_mutations(self):
        # The source snippets are input to ast.parse only.
        requests = (
            ('client.req("PUT", "/repos/a/b/pulls/1/merge")', "unapproved endpoint"),
            ('client.req("POST", "/graphql")', "unapproved endpoint"),
            ('label = "EnableAutoMerge"', "restricted name or literal"),
            ('client.raw("POST", "/repos/a/b/MERGES")', "unapproved endpoint"),
            ('client.raw("DELETE", "/repos/a/b/git/refs/heads/sample")', "unapproved endpoint"),
            ('client.raw("PATCH", "/repos/a/b/git/refs/heads/sample")', "unapproved endpoint"),
            ('client.raw("PUT", "/pulls/1/mer" "ge")', "unapproved endpoint"),
            ('client.raw("G" + "ET", "/ze" + "n")', "unapproved endpoint"),
            ('method = "GET"\nclient.raw(method, "/zen")', "unapproved endpoint"),
            ('payload = {"auto_merge": True}', "restricted name or literal"),
            ('client.req("POST", "/repos/a/b/pulls/1/reviews")', "unapproved endpoint"),
            ('client.req("POST", "/repos/a/b/actions/workflows/sample/dispatches")', "unapproved endpoint"),
            ('def mergePullRequest():\n    pass', "restricted name or literal"),
            ('reader = getattr(client, "r" + "aw")', "unapproved reflection"),
            ('client.req("GET", bytes.fromhex("2f7a656e").decode())', "unapproved endpoint"),
            ('client.req("GET", "/user")', "unapproved endpoint"),
            ('client.req("GET", "/repos/a/b/branches/main/protection")', "unapproved endpoint"),
            ('exec("pass")', "dynamic code"),
            ('client.req("GET", fixture.decode())', "unapproved endpoint"),
            ('import os\nos.system("")', "unapproved capability"),
            ('import os\nos.execvp("", [])', "unapproved capability"),
        )
        variants = [(f"source {i}", {"replay.py": self.sources["replay.py"] + "\n" + statement + "\n"}, reason)
                    for i, (statement, reason) in enumerate(requests, start=1)]
        variants.extend((
            ("new network module", {"extra.py": "import urllib.request\n"}, "unapproved dependency"),
            ("added permissions", {"constants.py": self.sources["constants.py"].replace(
                '"contents": "write",', '"contents": "write", "administration": "write",', 1)}, "TOKEN_PERMISSIONS"),
            ("same widening in both copies", {
                "constants.py": self.sources["constants.py"].replace('"pull_requests": "write"', '"pull_requests": "read"', 1),
                "appauth.py": self.sources["appauth.py"].replace('("pull_requests", "write")', '("pull_requests", "read")', 1),
            }, "_EXPECT_PERMS"),
            ("owner", {"constants.py": self.sources["constants.py"].replace('"gobha-me"', '"other-owner"', 1)}, "OWNER"),
            ("extra whitespace", {"minter.py": self.sources["minter.py"] + "\nimport  subprocess\n"}, "unapproved dependency"),
            ("multiple imports", {"engine.py": self.sources["engine.py"] + "\nimport os, subprocess\n"}, "unapproved dependency"),
            ("pty dependency", {"server.py": self.sources["server.py"] + "\nimport pty\n"}, "unapproved dependency"),
        ))
        self.assertEqual(len(variants), 28)
        for label, changes, reason in variants:
            with self.subTest(label=label):
                for name, source in changes.items():
                    self.assertNotEqual(source, self.sources.get(name))
                errors = audit_sources(self.sources | changes)
                self.assertRegex("\n".join(errors), re.escape(reason))

    def test_Q4_table_and_callsites_cannot_be_widened_together(self):
        sources = dict(self.sources)
        sources["github.py"] = sources["github.py"].replace('("GET", "/zen"),', '("GET", "/zen"),\n    ("GET", "/user"),', 1)
        sources["server.py"] = sources["server.py"].replace('.raw("GET", "/zen")', '.raw("GET", "/user")')
        errors = "\n".join(audit_sources(sources))
        self.assertIn("ALLOWED_TEMPLATES differs", errors)
        self.assertIn("unapproved endpoint", errors)

    def test_Q4_case_insensitive_scanning_and_indirect_capabilities(self):
        for statement, reason in (
            ('value = "BRANCHRULESET"', "restricted name"),
            ('value = "ho" + "oks"', "restricted name"),
            ('class DeploymentKEYS: pass', "restricted name"),
            ('client_method = client.raw', "indirect endpoint"),
        ):
            with self.subTest(statement=statement):
                source = self.sources["engine.py"] + "\n" + statement + "\n"
                self.assertIn(reason, "\n".join(audit_sources(self.sources | {"engine.py": source})))
