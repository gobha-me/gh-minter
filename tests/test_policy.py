import json
from pathlib import Path
import tempfile
import unittest

from unittest.mock import patch

from ghminter import __main__, config, github, minter, policy, validate

from support import ISSUE, REPO, SLUG, PlanFixture, StubGitHub, cfg, config_data, meta


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(github, "urllib_transport", side_effect=AssertionError("unexpected network")))

    def reject_plan(self, fixture, code, path=None):
        api = StubGitHub(fixture.base)
        with self.assertRaises(policy.Refuse) as caught:
            fixture.run(self.root, api=api)
        self.assertEqual(caught.exception.code, code)
        if path:
            self.assertIn(path, caught.exception.paths)
        self.assertEqual(api.mint_posts, [])

    def test_T30_protected_path_changes_and_renames_in_both_directions(self):
        content = b"same content"
        workflow = ".github/workflows/x.yml"
        cases = (
            ({"old.txt": content}, {workflow: content}, workflow),
            ({workflow: content}, {"new.txt": content}, workflow),
            ({workflow: content}, {}, workflow),
            ({workflow: content}, {".github": content}, workflow),
            ({".github": content}, {workflow: content}, workflow),
            ({}, {".GITHUB/x": content}, ".GITHUB/x"),
            ({}, {".Github/CODEOWNERS": content}, ".Github/CODEOWNERS"),
        )
        for before, after, path in cases:
            with self.subTest(before=list(before), after=list(after)):
                self.reject_plan(PlanFixture(before).add(after), "github_dir", path)

    def test_T30_diff_reports_both_ends_of_ordinary_rename(self):
        from ghminter.objects import diff_trees

        fixture = PlanFixture()
        old = fixture.tree({"old.txt": b"same"})
        new = fixture.tree({"new.txt": b"same"})
        changes = list(diff_trees(fixture.trees.__getitem__, old, new))
        self.assertCountEqual([(row[0], row[-1]) for row in changes], [("D", b"old.txt"), ("A", b"new.txt")])

    def test_T30_path_hygiene_and_case_collisions(self):
        cases = (
            (b"a/../b", "path_hygiene"), (b".git/notes.txt", "path_dotgit"),
            (b"a/.GIT/post-checkout", "path_dotgit"), (b"a\\b", "path_hygiene"),
            (b"a\0b", "path_hygiene"), (b"/a", "path_hygiene"), (b"a//b", "path_hygiene"),
            (b"a/\xff", "path_utf8"), (b"a/" + "é".encode() * 128, "path_long"),
            (b"line\nbreak", "path_control"),
        )
        for path, code in cases:
            with self.subTest(path=path):
                with self.assertRaisesRegex(policy.Refuse, f"^{code}$"):
                    policy.check_entry("A", "000000", "100644", path)
        for a, b in (("Readme.txt", "README.txt"), ("café.txt", "cafe\u0301.txt")):
            with self.subTest(a=a, b=b):
                self.reject_plan(PlanFixture().add({a: b"a", b: b"b"}), "case_collision")

    def test_T30_modes_follow_both_sides_of_change(self):
        for mode, value in (("120000", b"present.txt"), ("160000", "f" * 40)):
            with self.subTest(mode=mode):
                file = {"unsafe.txt": (mode, value)}
                self.reject_plan(PlanFixture().add(file), "mode", "unsafe.txt")
                self.reject_plan(PlanFixture(file).add({}), "mode", "unsafe.txt")
        self.reject_plan(PlanFixture({"script.txt": b"content"}).add(
            {"script.txt": ("100755", b"content")}), "mode_flip", "script.txt")

    def test_T30_tree_order_must_be_canonical(self):
        from ghminter.objects import ObjectError, parse_tree
        from support import oid, tree_bytes

        sha = oid("blob", b"ordinary content")
        for names in ((b"repeat", b"repeat"), (b"z-last", b"a-first")):
            with self.subTest(names=names):
                with self.assertRaises(ObjectError):
                    parse_tree(tree_bytes([("100644", name, sha) for name in names]))

    def test_T31_K4_pinned_floor_and_add_only_config(self):
        paths = (
            "tests/test_cli.py", "test_x.py", ".github/workflows/test.yml", ".gitmodules",
            "Makefile", "makefile", "GNUmakefile", "pyproject.toml", "conftest.py", "src/conftest.py",
            "tox.ini", "noxfile.py", "setup.cfg", "Tests/test_cli.py", "TESTS/x.py", "tests",
            "src/venice/testing/helpers.py", "scripts/run_tests.sh", "testdata/fixture.json", "spec/foo_spec.rb",
            "FooTest.java", "FooTest.java.test.js", "tests.py", "src/venice/test.py",
            ".github", ".GITHUB/workflows/x.yml", ".Github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS",
            ".gitattributes", "sitecustomize.py", ".github/actions/x/action.yml",
            "scripts/openapi-requirements.txt", ".gitleaks.toml", ".coveragerc", "requirements-dev.txt",
            "pytest.ini", "sub/Makefile", "src/pyproject.toml", "src/pytest.ini", "src/tox.ini", "src/setup.py",
            "usercustomize.py", "x.pth", ".pre-commit-config.yaml",
        )
        floor_configs = (cfg()["extra_refuse"], cfg(refuse_paths_ci=[], refuse_test_paths_ci=[],
                                                   refuse_harness_paths_ci=[])["extra_refuse"])
        report = {
            "Makefile", "pyproject.toml", "tox.ini", "noxfile.py", "setup.cfg", "TESTS/x.py",
            "conftest.py", "src/conftest.py", ".github", ".GITHUB/workflows/x.yml",
        }
        for path in paths:
            with self.subTest(path=path):
                for extra in floor_configs:
                    with self.assertRaises(policy.Refuse):
                        policy.check_entry("A", "000000", "100644", path.encode(), extra)
                if path in report:
                    print(f"REFUSED {path}")
        for path in ("src/venice/cli.py", "README.md", "src/venice/client.py", "docs/guide.md", "src/venice/api.py"):
            with self.subTest(path=path):
                self.assertIsNone(policy.refused_by_floor(path, floor_configs[0]))
        deny = cfg(refuse_paths_ci=[r"^docs/guide\.md$"], max_commits=2)
        self.assertEqual(deny["max_commits"], 2)
        self.assertEqual(policy.refused_by_floor("DOCS/guide.md", deny["extra_refuse"]), "config_path")
        self.assertEqual(policy.refused_by_floor("Makefile", deny["extra_refuse"]), "harness_path")

    def test_T32_metadata_shape_charsets_and_lengths(self):
        original = meta()
        for field, value in original.items():
            invalid = [None, "", value + "\0", value + "\r", value + "\r\n", "a" * 9000]
            if field not in ("title", "body"):
                invalid.append("ａ" + value[1:])
            if field != "body":
                invalid.append(value + "\n")
            for bad in invalid:
                with self.subTest(field=field, bad=repr(bad)[:72]):
                    with self.assertRaises(policy.Refuse):
                        validate.validate_meta(dict(original, **{field: bad}), [REPO], ["lane-local"])
        for invalid_meta in ({k: v for k, v in original.items() if k != "branch"}, dict(original, extra="yes")):
            with self.assertRaisesRegex(policy.Refuse, "^meta$"):
                validate.validate_meta(invalid_meta, [REPO], ["lane-local"])

    def test_T32_positive_numeric_slug_and_unambiguous_branch(self):
        for repo, issue, slug in ((REPO, ISSUE, SLUG), ("sample", "292", "123-fix"), ("sample-292", "123", "fix")):
            branch = f"agent/claude-{repo}-{issue}-{slug}"
            request = meta(repo=repo, issue=issue, slug=slug, branch=branch, body="Normal\ntext\twith a tab")
            with self.subTest(repo=repo, issue=issue, slug=slug):
                self.assertEqual(validate.validate_meta(request, [repo], ["lane-local"]), request)
                with self.assertRaisesRegex(policy.Refuse, "^branch$"):
                    validate.validate_meta(dict(request, branch=branch + "x"), [repo], ["lane-local"])

    def test_T32_issue_zero_and_seven_digits_are_invalid(self):
        for issue in ("0", "1234567"):
            with self.subTest(issue=issue):
                request = meta(issue=issue, branch=f"agent/claude-{REPO}-{issue}-{SLUG}")
                with self.assertRaisesRegex(policy.Refuse, "^issue$"):
                    validate.validate_meta(request, [REPO], ["lane-local"])

    def test_T32_model_and_body_trailer_spoofing(self):
        for model in ("test model", "test,model", "test(model)", "test\nmodel", "a" * 41):
            with self.subTest(model=model):
                with self.assertRaisesRegex(policy.Refuse, "^model$"):
                    validate.validate_meta(meta(model=model), [REPO], ["lane-local"])
        for label in ("Agent: sample", "Forge-Action: sample"):
            for prefix in ("", "Notes\n", "Notes\r", "Notes\r\n", "Notes\n ", "Notes\n\t"):
                with self.subTest(prefix=prefix, label=label):
                    with self.assertRaises(policy.Refuse):
                        validate.validate_meta(meta(body=prefix + label), [REPO], ["lane-local"])

    def test_T32_utf8_body_cap_in_bytes(self):
        with self.assertRaisesRegex(policy.Refuse, "^body$"):
            validate.validate_meta(meta(body="é" * 33), [REPO], ["lane-local"], max_body_bytes=64)
        self.assertEqual(validate.validate_meta(meta(body="é" * 32), [REPO], ["lane-local"],
                                               max_body_bytes=64)["body"], "é" * 32)

    def test_T33_rejects_configuration_that_expands_authority(self):
        prohibited = {
            "token_permissions": {}, "permissions": {}, "owner": "other", "owner_login": "other",
            "api_url": "https://example.invalid", "unknown_key": False, "api": "https://example.invalid",
            "git_base": "file:///temporary", "pr_footer_lines": ["custom"],
            "max_bundle_bytes": 5242881, "max_commits": 51, "max_changed_files": 201,
            "max_body_bytes": 8193, "request_timeout_s": 241, "rate_limit_per_hour": 61,
            "max_inflight": 5, "revoke_verify_tries": 6, "revoke_verify_delay_s": 11,
        }
        path = Path(self.root) / "configuration.json"
        for field, value in prohibited.items():
            with self.subTest(field=field):
                path.write_text(json.dumps(config_data(**{field: value})))
                with patch.object(minter, "startup") as startup:
                    with self.assertRaises(config.ConfigError):
                        __main__.main(["serve", "--config", str(path), "--key", "unused",
                                       "--tls-cert", "unused", "--tls-key", "unused", "--handoff", self.root])
                    startup.assert_not_called()
