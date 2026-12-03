"""Real Git operations are confined to disposable local repositories."""

import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ghminter import bundle, constants, handoff, unpacker
from ghminter.policy import Refuse

from known_failures import known_red
from support import OWNER, REPO, RID, ROOT, PlanFixture, b64, bundle_header, commit_bytes, oid, tree_bytes


SECOND_RID = "1234abcd5678ef91"
GIT_ENV = {
    "PATH": os.defpath, "GIT_ALLOW_PROTOCOL": "file", "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C",
}
CLI_ENV = {"PATH": os.defpath, "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}


def run_git(*args, stdin=None):
    return subprocess.run(["git", *args], env=GIT_ENV, input=stdin,
                          capture_output=True, check=True, timeout=10).stdout


class GitBundleTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.handoff = self.work / "handoff"
        handoff.ensure_layout(self.handoff)
        self.origin = self.work / "origin" / OWNER / (REPO + ".git")
        self.origin.parent.mkdir(parents=True)
        run_git("init", "--bare", "--template=", "--object-format=sha1", str(self.origin))
        self.prepare_bundle(PlanFixture({"old.txt": b"fixture"}).add({"new.txt": b"fixture", "src/file.txt": b"addition"}))
        self.local_git = (self.work / "origin").as_uri()
        self.original_git_run = unpacker.Git.run

    def prepare_bundle(self, fixture, *, literal_tree=None):
        self.fixture = fixture
        for kind, objects in (("blob", self.fixture.blobs.items()),
                              ("tree", self.fixture.trees.items()),
                              ("commit", [(self.fixture.base, self.fixture.base_raw),
                                          (self.fixture.tip, base64.b64decode(self.fixture.commits[0]["raw_b64"]))])):
            for sha, raw in objects:
                options = ["--literally"] if kind == "tree" and sha == literal_tree else []
                result = run_git("--git-dir", str(self.origin), "hash-object", "-w", "-t", kind, *options,
                                 "--stdin", stdin=raw)
                self.assertEqual(result.strip().decode(), sha, f"fixture {kind} differs from Git")
        ref = "refs/heads/sample"
        run_git("--git-dir", str(self.origin), "update-ref", ref, self.fixture.tip)
        run_git("--git-dir", str(self.origin), "update-ref", "refs/heads/main", self.fixture.base)
        self.bundle_file = self.work / "fixture.bundle"
        self.bundle_file.unlink(missing_ok=True)
        run_git("--git-dir", str(self.origin), "bundle", "create", str(self.bundle_file), ref, "^" + self.fixture.base)
        self.bundle = self.bundle_file.read_bytes()
        self.request = {"repo": REPO, "base_sha": self.fixture.base, "branch": "refs/heads/sample"}

    def put(self, rid=RID):
        handoff.put_request(self.handoff, rid, self.request, self.bundle)

    def file_base(self, git, *args, extra=(), env_extra=None, **kwargs):
        if args[0] == "fetch" and "--depth=1" in args:
            self.assertEqual(args[-2], self.origin.as_uri())
            self.assertEqual(extra, ("protocol.https.allow=always",))
            self.assertEqual(env_extra, {"GIT_ALLOW_PROTOCOL": "https"})
            extra = ("protocol.file.allow=always",)
            env_extra = {"GIT_ALLOW_PROTOCOL": "file"}
        return self.original_git_run(git, *args, extra=extra, env_extra=env_extra, **kwargs)

    def allow_local_base(self):
        def run(git, *args, **kwargs):
            return self.file_base(git, *args, **kwargs)

        return patch.object(unpacker.Git, "run", new=run)

    def test_T35_real_thin_bundle_uses_scoped_protocol_and_no_credentials(self):
        self.put()
        runner = subprocess.run
        output = self.handoff / "out" / RID
        output.mkdir()
        with self.allow_local_base(), patch.object(subprocess, "run", wraps=runner) as spy:
            unpacker.unpack_one(self.handoff / "in" / RID, output, git_base=self.local_git, timeout_s=5)
        manifest = handoff.wait_manifest(self.handoff, RID, 0.1)
        self.assertEqual(bundle.parse_header(self.bundle, self.fixture.base)["head_sha"], self.fixture.tip)
        self.assertEqual(manifest["base_sha"], self.fixture.base)
        self.assertEqual(manifest["head_sha"], self.fixture.tip)
        self.assertEqual(manifest["commits"], self.fixture.commits)
        self.assertEqual(handoff.read_object_file(self.handoff, RID, next(
            sha for sha, blob in self.fixture.blobs.items() if blob == b"addition"), 20), b"addition")

        calls = [call for call in spy.call_args_list if call.args[0][0] == "git"]
        fetches = [call for call in calls if "fetch" in call.args[0]]
        self.assertEqual(len(fetches), 2)
        for call in fetches:
            args, env = call.args[0], call.kwargs["env"]
            for setting in ("protocol.allow=never", "protocol.file.allow=always", "credential.helper=",
                            "transfer.fsckObjects=true", "fetch.fsckObjects=true"):
                self.assertIn(setting, args)
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "file")
            self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
            self.assertFalse(any(word in " ".join(args).casefold() for word in ("authorization", "extraheader")))
            self.assertFalse(any(word in " ".join(env).casefold() for word in ("token", "credential", "github_app")))
        non_fetch = [call for call in calls if call not in fetches]
        self.assertTrue(non_fetch)
        for call in non_fetch:
            self.assertNotIn("protocol.file.allow=always", call.args[0])
            self.assertNotIn("GIT_ALLOW_PROTOCOL", call.kwargs["env"])
        diff = next(call.args[0] for call in calls if "diff-tree" in call.args[0])
        self.assertIn("--no-renames", diff)
        self.assertIn("-r", diff)
        self.assertFalse(any(arg.startswith("--diff-filter") for arg in diff))

    def test_T35_git_fsck_rejects_noncanonical_neutral_trees(self):
        for names in ((b"repeated.txt", b"repeated.txt"), (b"z-last.txt", b"a-first.txt")):
            with self.subTest(names=names):
                fixture = PlanFixture({"base.txt": b"ordinary content"})
                blob = next(iter(fixture.blobs))
                raw_tree = tree_bytes([("100644", name, blob) for name in names])
                tree = oid("tree", raw_tree)
                fixture.trees[tree] = raw_tree
                raw_commit = commit_bytes(tree, [fixture.base])
                fixture.tip = oid("commit", raw_commit)
                fixture.commits.append({"reported_id": fixture.tip, "raw_b64": b64(raw_commit)})
                self.prepare_bundle(fixture, literal_tree=tree)
                self.put()
                run = subprocess.run
                try:
                    with self.allow_local_base(), patch.object(subprocess, "run", wraps=run) as spy:
                        unpacker.process(self.handoff, RID, self.local_git, timeout_s=5)
                    with self.assertRaisesRegex(Refuse, "^unpack_git$"):
                        handoff.wait_manifest(self.handoff, RID, 0.1)
                    self.assertTrue(any("transfer.fsckObjects=true" in c.args[0] for c in spy.call_args_list))
                finally:
                    handoff.cleanup_request(self.handoff, RID)

    def reject_unpack_entries(self, entries):
        self.prepare_bundle(PlanFixture({"notes.txt": b"plain fixture"}).add(entries))
        self.put()
        try:
            with self.allow_local_base():
                unpacker.process(self.handoff, RID, self.local_git, timeout_s=5)
            with self.assertRaises(Refuse) as caught:
                handoff.wait_manifest(self.handoff, RID, 0.1)
            self.assertIn(caught.exception.code, {"unpack_git", "unpack_mode", "unpack_case_collision"})
        finally:
            handoff.cleanup_request(self.handoff, RID)

    @known_red("ISSUE-DRAFT-08")
    def test_T35_unpacker_rejects_symlink(self):
        self.reject_unpack_entries({"fixture-link": ("120000", b"notes.txt")})

    @known_red("ISSUE-DRAFT-08")
    def test_T35_unpacker_rejects_gitlink(self):
        self.reject_unpack_entries({"fixture-reference": ("160000", self.fixture.base)})

    @known_red("ISSUE-DRAFT-08")
    def test_T35_unpacker_rejects_case_collision(self):
        self.reject_unpack_entries({"Note.txt": b"capitalized", "note.txt": b"lowercase"})

    def test_T35_file_fetch_fails_without_command_exception(self):
        self.put()

        def without_exception(git, *args, extra=(), env_extra=None, **kwargs):
            if args[0] == "fetch" and "--depth=1" not in args:
                extra, env_extra = (), None
            return self.file_base(git, *args, extra=extra, env_extra=env_extra, **kwargs)

        with patch.object(unpacker.Git, "run", new=without_exception):
            unpacker.process(self.handoff, RID, self.local_git, timeout_s=5)
        with self.assertRaisesRegex(Refuse, "^unpack_git$"):
            handoff.wait_manifest(self.handoff, RID, 0.1)

    def test_T34_thin_bundle_needs_verified_base(self):
        self.put()

        def no_base(git, *args, **kwargs):
            if args[0] == "fetch" and "--depth=1" in args:
                return b""
            return self.file_base(git, *args, **kwargs)

        with patch.object(unpacker.Git, "run", new=no_base):
            unpacker.process(self.handoff, RID, self.local_git, timeout_s=5)
        with self.assertRaisesRegex(Refuse, "^unpack_git$"):
            handoff.wait_manifest(self.handoff, RID, 0.1)
        self.assertFalse((self.handoff / "in" / RID).exists())

    def test_K3_size_is_checked_before_reading_blob(self):
        self.put()
        candidate = next(sha for sha, data in self.fixture.blobs.items() if data == b"addition")
        operations = []

        def report_size(git, *args, **kwargs):
            operations.append(args)
            if args == ("cat-file", "-s", candidate):
                return f"{constants.MAX_BUNDLE_BYTES + 1}\n".encode()
            if args == ("cat-file", "blob", candidate):
                raise AssertionError("oversized blob was read")
            return self.file_base(git, *args, **kwargs)

        peak_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        with patch.object(unpacker.Git, "run", new=report_size):
            unpacker.process(self.handoff, RID, self.local_git, timeout_s=5)
        with self.assertRaisesRegex(Refuse, "^unpack_size$"):
            handoff.wait_manifest(self.handoff, RID, 0.1)
        self.assertIn(("cat-file", "-s", candidate), operations)
        self.assertNotIn(("cat-file", "blob", candidate), operations)
        self.assertLess(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - peak_before, 8192)

    def test_T36_concurrent_requests_publish_independent_manifests(self):
        self.put()
        self.put(SECOND_RID)
        with self.allow_local_base(), ThreadPoolExecutor(2) as pool:
            tasks = [pool.submit(unpacker.process, self.handoff, rid, self.local_git, timeout_s=5)
                     for rid in (RID, SECOND_RID)]
            for task in tasks:
                task.result(timeout=10)
        for rid in (RID, SECOND_RID):
            with self.subTest(rid=rid):
                self.assertEqual(handoff.wait_manifest(self.handoff, rid, 0.1)["head_sha"], self.fixture.tip)
                self.assertFalse((self.handoff / "in" / rid).exists())
        handoff.cleanup_request(self.handoff, RID)
        self.assertTrue((self.handoff / "out" / SECOND_RID / "manifest.json").is_file())


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        handoff.ensure_layout(self.root)

    def test_T28_unpack_cli_has_no_key_config_or_tls_flags(self):
        for flag in ("--key", "--config", "--tls-cert", "--tls-key", "--git-base"):
            with self.subTest(flag=flag):
                completed = subprocess.run([sys.executable, "-m", "ghminter", "unpack", "--handoff", str(self.root),
                                            flag, "file:///local-fixture"], cwd=ROOT, env=CLI_ENV,
                                           capture_output=True, text=True, timeout=3)
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertIn("git-base is a constant" if flag == "--git-base" else "unrecognized arguments",
                              completed.stderr)

    def test_T28_unpack_refuses_credential_environment(self):
        for name in ("GHMINTER_KEY_FILE", "GH_TOKEN", "GITHUB_APP_ID", "GITHUB_APP_PRIVATE_KEY", "GITHUB_TOKEN"):
            with self.subTest(name=name):
                completed = subprocess.run([sys.executable, "-m", "ghminter", "unpack", "--handoff", str(self.root)],
                                           cwd=ROOT, env=dict(CLI_ENV, **{name: "dummy-canary"}),
                                           capture_output=True, text=True, timeout=3)
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn("refusing to run with credential environment", completed.stderr)
                self.assertNotIn("dummy-canary", completed.stderr)

    def test_T36_bad_request_ids_are_ignored(self):
        names = ("1", RID.upper(), RID + "a", "z" * 16, ".tmp-" + RID)
        for name in (*names, RID):
            (self.root / "in" / name).mkdir()
        (self.root / "in" / SECOND_RID).symlink_to(self.root / "in" / RID, target_is_directory=True)
        with patch.dict(os.environ, CLI_ENV, clear=True), patch.object(unpacker, "process") as process:
            unpacker.serve_handoff(self.root, once=True)
        process.assert_called_once_with(self.root, RID, constants.GIT_BASE)

    def test_T36_caps_apply_to_bundle_manifest_and_blob(self):
        with self.assertRaisesRegex(Refuse, "^handoff_request$"):
            handoff.put_request(self.root, RID, {}, b"x" * (constants.MAX_BUNDLE_BYTES + 1))
        result = self.root / "out" / RID
        result.mkdir()
        manifest = result / "manifest.json"
        with manifest.open("wb") as output:
            output.truncate(constants.MAX_MANIFEST_BYTES + 1)
        with self.assertRaisesRegex(Refuse, "^handoff_file$"):
            handoff.wait_manifest(self.root, RID, 0.1)
        objects = result / "objects"
        objects.mkdir()
        sha = "a" * 40
        (objects / sha).write_bytes(b"x" * 65)
        with self.assertRaisesRegex(Refuse, "^handoff_file$"):
            handoff.read_object_file(self.root, RID, sha, 64)

    def test_T36_output_leaves_must_be_regular_files(self):
        source = self.root / "source"
        source.write_text("{}")
        result = self.root / "out" / RID
        objects = result / "objects"
        objects.mkdir(parents=True)
        sha = "a" * 40
        for target in (result / "manifest.json", objects / sha):
            for kind in ("symlink", "fifo", "directory"):
                with self.subTest(target=target.name, kind=kind):
                    if kind == "symlink":
                        target.symlink_to(source)
                    elif kind == "fifo":
                        os.mkfifo(target)
                    else:
                        target.mkdir()
                    try:
                        with self.assertRaisesRegex(Refuse, "^handoff_file$"):
                            if target.name == sha:
                                handoff.read_object_file(self.root, RID, sha, 64)
                            else:
                                handoff.wait_manifest(self.root, RID, 0.1)
                    finally:
                        target.rmdir() if kind == "directory" else target.unlink()

    @known_red("ISSUE-DRAFT-09")
    def test_T36_no_symlinked_objects_directory(self):
        outside = self.root / "other-output"
        outside.mkdir()
        sha = "a" * 40
        (outside / sha).write_bytes(b"fixture")
        result = self.root / "out" / RID
        result.mkdir()
        (result / "objects").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(Refuse, "^handoff_file$"):
            handoff.read_object_file(self.root, RID, sha, 64)

    def test_T36_error_manifest_and_stale_cleanup(self):
        result = self.root / "out" / RID
        result.mkdir()
        error_path = result / "error.json"
        for code, expected in (("unpack_size", "unpack_size"), ("git", "unpack_git"), ("not a code", "unpack_error")):
            with self.subTest(code=code):
                error_path.write_text(json.dumps({"code": code}))
                with self.assertRaisesRegex(Refuse, f"^{expected}$"):
                    handoff.wait_manifest(self.root, RID, 0.1)
        for dirname in ("in", "out"):
            folder = self.root / dirname / ".tmp-old"
            folder.mkdir()
            os.utime(folder, (10, 10))
        self.assertEqual(handoff.clean_stale(self.root, now=1000), 2)
        self.assertTrue(result.is_dir())

    def test_T36_git_timeout_reaps_child(self):
        interpreter = sys.executable
        started = self.root / "pid"
        actual_run = subprocess.run
        child = f"import os, time; open({str(started)!r}, 'w').write(str(os.getpid())); time.sleep(20)"
        git = unpacker.Git("unused", str(self.root), unpacker.time.monotonic() + 0.5)

        def replace_git(args, **kwargs):
            self.assertEqual(args[0], "git")
            return actual_run([interpreter, "-c", child], **kwargs)

        with patch.object(subprocess, "run", side_effect=replace_git):
            with self.assertRaisesRegex(Refuse, "^unpack_timeout$"):
                git.run("rev-parse", "HEAD")
        pid = int(started.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_T34_unpacker_checks_header_before_git(self):
        base, head = "a" * 40, "b" * 40
        for code, options in (("bundle_prereq", {"prereqs": []}),
                              ("bundle_prereq", {"prereqs": ["c" * 40]}),
                              ("bundle_prereq", {"prereqs": [base, "c" * 40]}),
                              ("bundle_refs", {"refs": [(head, "refs/heads/one"), (head, "refs/heads/two")]}),
                              ("bundle_header", {"version": 3}),
                              ("bundle_header", {"note": "x" * 4096})):
            with self.subTest(options=list(options)):
                handoff.put_request(self.root, RID, {"repo": REPO, "base_sha": base},
                                    bundle_header(base, head, **options))
                with patch.object(subprocess, "run", side_effect=AssertionError("Git must not run")) as run:
                    unpacker.process(self.root, RID)
                run.assert_not_called()
                with self.assertRaisesRegex(Refuse, "^unpack_" + code + "$"):
                    handoff.wait_manifest(self.root, RID, 0.1)
                handoff.cleanup_request(self.root, RID)
