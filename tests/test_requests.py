import base64
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from ghminter import appauth, constants, github, handoff, logjson, minter, redact, replay
from ghminter.policy import Refuse

from known_failures import known_red
from support import (
    API, BRANCH, CREDS, IDENT, JWT, OTHER, PERMS, PROJECT, REPO, RID, TOKEN, TRAILER,
    PlanFixture, StubGitHub, b64, bundle_header, cfg, meta, oid,
)


class RequestTests(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(redact, "_SECRETS", set()))
        self.enterContext(patch.object(github, "urllib_transport", side_effect=AssertionError("unexpected network")))
        self.fixture = PlanFixture().add({"src/sample.py": b"print(42)\n"})

    def refused(self, code, *, expect_mint=False, **options):
        api = options.pop("api", StubGitHub(self.fixture.base))
        with self.assertRaises(Refuse) as caught:
            self.fixture.run(self.root, api=api, **options)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(len(api.mint_posts), int(expect_mint), "token POST count before refusal")
        return api

    def test_success_replays_validated_objects_and_appends_fixed_footer(self):
        api = StubGitHub(self.fixture.base)
        with patch.object(subprocess, "Popen", side_effect=AssertionError("keyed request spawned a child")) as spawn:
            result = self.fixture.run(self.root, api=api, request=meta(self.fixture.base, body="Notes\n\n"))
        spawn.assert_not_called()
        self.assertEqual(result["head_sha"], self.fixture.tip)
        self.assertEqual(result["number"], 47)
        self.assertEqual(result["branch"], BRANCH)
        self.assertEqual(result["request_id"], RID)
        self.assertTrue(result["revoke_confirmed"])
        self.assertEqual(len(api.mint_posts), 1)
        self.assertEqual(api.mint_posts[0][3], {"permissions": PERMS, "repositories": [REPO]})
        self.assertIsNone(api.calls[0][2])
        self.assertIsNone(api.calls[1][2])
        self.assertEqual([c[1].removeprefix(PROJECT) for c in api.writes],
                         ["/git/blobs", "/git/trees", "/git/trees", "/git/commits", "/git/refs", "/pulls"])
        self.assertEqual(api.writes[-2][3], {"ref": "refs/heads/" + BRANCH, "sha": self.fixture.tip})
        self.assertEqual(api.writes[-1][3], {
            "title": "Update sample", "head": BRANCH, "base": "main", "draft": False,
            "body": f"Notes\n\n{TRAILER}\nForge-Action: gh-minter {RID}\n",
        })
        self.assertEqual([c[:2] for c in api.calls[-2:]], [
            ("DELETE", "/installation/token"), ("GET", "/installation/repositories?per_page=1"),
        ])
        self.assertEqual(list((Path(self.root) / "in").iterdir()), [])
        self.assertEqual(list((Path(self.root) / "out").iterdir()), [])

    def test_T5_default_branch(self):
        self.refused("default_branch", api=StubGitHub(self.fixture.base, default=BRANCH))

    def test_T6_branch_must_match_rebuilt_name(self):
        for branch in ("main", BRANCH + "\n", BRANCH[:-1] + "y"):
            with self.subTest(branch=branch):
                self.refused("branch", request=meta(self.fixture.base, branch=branch))

    def test_T7_T8_T11_existing_issue_refs_prevent_writes(self):
        for refs in ([BRANCH], [BRANCH + "-other"], [BRANCH, BRANCH + "-other"]):
            with self.subTest(refs=refs):
                api = StubGitHub(self.fixture.base, refs=refs)
                try:
                    with self.assertRaises(Refuse) as caught:
                        self.fixture.run(self.root, api=api)
                    self.assertIn(caught.exception.code, {"branch_exists", "ref_exists", "duplicate_issue"})
                finally:
                    self.assertEqual(api.writes, [])

    def test_existing_issue_refs_also_prevent_replay_writes(self):
        for refs in ([BRANCH], [BRANCH + "-other"], [BRANCH, BRANCH + "-other"]):
            with self.subTest(refs=refs):
                api = StubGitHub(self.fixture.base, refs=refs)
                client = github.Client(API, ("token", TOKEN), api)
                plan = {"base_sha": self.fixture.base, "blobs": {}, "tree_order": [], "commits": [],
                        "head_sha": self.fixture.tip}
                with self.assertRaisesRegex(Refuse, "^branch_exists$"):
                    replay.replay_and_open_pr(client, meta(self.fixture.base), plan, RID)
                self.assertEqual(api.writes, [])

    def test_T9_stale_base_before_handoff(self):
        api = StubGitHub(OTHER)
        with patch.object(handoff, "put_request", side_effect=Refuse("unexpected_handoff")) as put:
            with patch.object(appauth, "app_jwt", return_value=JWT):
                with self.assertRaisesRegex(Refuse, "^stale_base$"):
                    minter.handle_pr(cfg(), CREDS, meta(self.fixture.base),
                                     bundle_header(self.fixture.base, self.fixture.tip), RID, self.root, transport=api)
            put.assert_not_called()
        self.assertEqual(api.mint_posts, [])

    def test_T9_tip_change_before_replay_blocks_all_writes(self):
        api = StubGitHub(self.fixture.base, authenticated_tip=OTHER)
        self.refused("stale_base", api=api, expect_mint=True)
        self.assertEqual(api.writes, [])
        self.assertEqual(api.calls[-2][:2], ("DELETE", "/installation/token"))

    def test_replay_plan_base_must_equal_request_base(self):
        api = StubGitHub(self.fixture.base)
        client = github.Client(API, ("token", TOKEN), api)
        plan = {"base_sha": OTHER, "blobs": {}, "tree_order": [], "commits": [], "head_sha": self.fixture.tip}
        with self.assertRaisesRegex(Refuse, "^stale_base$"):
            replay.replay_and_open_pr(client, meta(self.fixture.base), plan, RID)
        self.assertEqual(api.writes, [])

    def test_T10_two_refs(self):
        bundle = bundle_header(self.fixture.base, self.fixture.tip,
                               refs=[(self.fixture.tip, "refs/heads/one"), (OTHER, "refs/heads/two")])
        self.refused("bundle_refs", bundle=bundle)

    def test_prerequisite_vector_version_and_header_cap(self):
        cases = [
            ("bundle_prereq", {"prereqs": []}),
            ("bundle_prereq", {"prereqs": [OTHER]}),
            ("bundle_prereq", {"prereqs": [self.fixture.base, OTHER]}),
            ("bundle_header", {"version": 3}),
            ("bundle_header", {"note": "x" * 4096}),
        ]
        for code, kwargs in cases:
            api = StubGitHub(self.fixture.base)
            with self.subTest(options=list(kwargs)):
                self.refused(code, bundle=bundle_header(self.fixture.base, self.fixture.tip, **kwargs), api=api)
                self.assertEqual(api.calls, [])

    def test_bundle_commit_file_and_aggregate_blob_caps_apply_before_mint(self):
        api = StubGitHub(self.fixture.base)
        self.refused("size", bundle=b"x" * 1025, settings=cfg(max_bundle_bytes=1024), api=api)
        self.assertEqual(api.calls, [])
        self.fixture.add({"src/sample.py": b"print(43)\n"})
        self.refused("commit_count", settings=cfg(max_commits=1))
        self.fixture = PlanFixture().add({"a.txt": b"a" * 600, "b.txt": b"b" * 600})
        self.refused("too_many_files", settings=cfg(max_changed_files=1))
        self.refused("blob_size", settings=cfg(max_bundle_bytes=1024))

    def test_T24_real_commit_and_changed_file_caps(self):
        self.assertEqual((constants.MAX_COMMITS, constants.MAX_FILES), (50, 200))
        for commits, extra_change, refusal in (
            (50, False, None), (51, False, "commit_count"), (50, True, "too_many_files"),
        ):
            with self.subTest(commits=commits, changed_files=4 * commits + extra_change):
                self.fixture = PlanFixture()
                for revision in range(commits):
                    files = {
                        f"src/item-{index}.txt": f"revision {revision}, file {index}\n".encode()
                        for index in range(4)
                    }
                    if extra_change and revision == commits - 1:
                        files["src/extra.txt"] = b"one extra change"
                    self.fixture.add(files)
                api = StubGitHub(self.fixture.base)
                if refusal:
                    self.refused(refusal, api=api)
                    self.assertEqual(api.writes, [])
                else:
                    result = self.fixture.run(self.root, api=api)
                    self.assertEqual(result["head_sha"], self.fixture.tip)
                    self.assertEqual(sum(path == PROJECT + "/git/commits" for _, path, _, _ in api.writes), 50)
                    self.assertEqual(api.writes[-2][3]["sha"], self.fixture.tip)

    def test_T25_twenty_varied_commits_preserve_every_object_id(self):
        fixture = PlanFixture({"old.txt": b"rename me", "delete.txt": b"retire me"})
        files = {"moved.txt": b"rename me", "delete.txt": b"retire me"}
        fixture.add(files)
        del files["delete.txt"]
        fixture.add(files)
        files["bin/demo"] = ("100755", b"fixture executable\n")
        fixture.add(files)
        files["bin/tools/demo"] = files.pop("bin/demo")
        fixture.add(files)
        files["docs/日本語/café.txt"] = "résumé\n".encode()
        fixture.add(files, message=f"Déjà vu — 日本語\n\n{TRAILER}\n")
        fixture.add(files, message=f"{TRAILER}\n")
        for revision in range(6, 20):
            files[f"src/group-{revision % 3}/entry.txt"] = f"revision {revision}\n".encode()
            fixture.add(files, message=f"Révision {revision}\n\n{TRAILER}",
                        author_date=f"{1700000000 + revision} +0530",
                        commit_date=f"{1700000000 + 2 * revision} -0730")

        api = StubGitHub(fixture.base)
        with patch.object(api, "object_sha", wraps=api.object_sha) as returned_oid:
            result = fixture.run(self.root, api=api)
        expected_commits = [oid("commit", base64.b64decode(item["raw_b64"])) for item in fixture.commits]
        self.assertEqual(len(expected_commits), 20)
        actual_commits = []
        for call in returned_oid.call_args_list:
            kind, body = call.args
            actual = api.object_sha(kind, body)
            if kind == "commit":
                actual_commits.append(actual)
            elif kind == "tree":
                self.assertIn(actual, fixture.trees)
            else:
                self.assertIn(actual, fixture.blobs)
        self.assertEqual(actual_commits, expected_commits)
        self.assertEqual(result["head_sha"], expected_commits[-1])
        self.assertEqual(api.writes[-2][3], {"ref": "refs/heads/" + BRANCH, "sha": expected_commits[-1]})

    def test_T25_mode_flip_and_empty_message_refuse_before_replay(self):
        for fixture, refusal in (
            (PlanFixture({"tool": b"fixture"}).add({"tool": ("100755", b"fixture")}), "mode_flip"),
            (PlanFixture().add({"src/entry.txt": b"fixture"}, message=""), "attribution"),
        ):
            with self.subTest(refusal=refusal):
                self.fixture = fixture
                api = StubGitHub(fixture.base)
                self.refused(refusal, api=api)
                self.assertEqual(api.writes, [])

    def test_public_repo_state_is_required_before_handoff_or_mint(self):
        for state in ({"archived": True}, {"private": True}, {"owner": {"login": "another-owner"}}):
            with self.subTest(state=state):
                calls = []

                def transport(method, url, headers, body):
                    calls.append((method, url, headers, body))
                    self.assertEqual((method, url, body), ("GET", API + PROJECT, None))
                    self.assertNotIn("Authorization", headers)
                    payload = {"owner": {"login": "gobha-me"}, "default_branch": "main"}
                    return 200, {}, json.dumps(payload | state).encode()

                with patch.object(handoff, "put_request") as put:
                    with self.assertRaisesRegex(Refuse, "^repo_state$"):
                        minter.handle_pr(cfg(), CREDS, meta(self.fixture.base),
                                         bundle_header(self.fixture.base, self.fixture.tip), RID, self.root,
                                         transport=transport)
                put.assert_not_called()
                self.assertEqual(len(calls), 1)

    def test_ref_create_conflict_does_not_open_pr(self):
        api = self.refused("ref_exists", api=StubGitHub(self.fixture.base, ref_status=422), expect_mint=True)
        self.assertEqual(api.writes[-1][1], PROJECT + "/git/refs")
        self.assertEqual(api.calls[-2][:2], ("DELETE", "/installation/token"))

    def test_T24_T25_each_sha_mismatch_stops_before_ref_and_revokes(self):
        for kind, tail in (("blob", "blobs"), ("tree", "trees"), ("commit", "commits")):
            with self.subTest(kind=kind):
                api = self.refused("sha_mismatch", api=StubGitHub(self.fixture.base, wrong_sha=kind), expect_mint=True)
                self.assertEqual(api.writes[-1][1], PROJECT + "/git/" + tail)
                self.assertEqual(api.calls[-2][:2], ("DELETE", "/installation/token"))
                self.assertEqual(api.calls[-1][:2], ("GET", "/installation/repositories?per_page=1"))

    def test_T1_T2_permissions_and_repository_echo_must_match(self):
        cases = [
            {"permissions": {"contents": "write"}},
            {"permissions": dict(PERMS, contents="read")},
            {"permissions": dict(PERMS, issues="write")},
            {"permissions": dict(PERMS, metadata="write")},
            {"repositories": []}, {"repositories": ["wrong"]},
            {"repositories": [REPO, "extra"]}, {"repositories": [REPO, REPO]},
        ]
        for change in cases:
            with self.subTest(change=change):
                api = StubGitHub(self.fixture.base, **change)
                with self.assertRaises(appauth.MintError):
                    self.fixture.run(self.root, api=api)
                self.assertEqual(len(api.mint_posts), 1)
                self.assertEqual(api.writes, [])
                self.assertEqual(api.calls[-2][:2], ("DELETE", "/installation/token"))
                self.assertEqual(api.calls[-1][:2], ("GET", "/installation/repositories?per_page=1"))

    def test_T4_revoke_attempts_and_deadline(self):
        for probe, tries, delay, expected_times, elapsed, confirmed in (
            (401, 5, 2, [0], 0, True), (200, 3, 2, [0, 2, 4], 6, False),
            (200, 100, 7, [0, 7, 14, 15], 15, False),
        ):
            with self.subTest(probe=probe, tries=tries, delay=delay):
                now = [100.0]

                def sleep(seconds):
                    self.assertGreater(seconds, 0)
                    now[0] += seconds

                api = StubGitHub(self.fixture.base, revoke_probe=probe)
                probe_times = []

                def transport(method, url, headers, body):
                    if method == "GET":
                        probe_times.append(now[0] - 100)
                    return api(method, url, headers, body)

                token = appauth.InstallationToken(CREDS, [REPO], transport, clock=lambda: now[0], sleep=sleep,
                                                 revoke_tries=tries, revoke_delay_s=delay)
                with patch.object(appauth, "app_jwt", return_value=JWT), token:
                    pass
                self.assertEqual(probe_times, expected_times)
                self.assertEqual([c[0] for c in api.calls], ["POST", "DELETE"] + ["GET"] * len(expected_times))
                self.assertEqual(now[0] - 100, elapsed)
                self.assertIsNone(token._tok)
                self.assertIs(token.revoke_confirmed, confirmed)

    def test_T3_T21_token_canaries_are_scrubbed_in_errors_and_json_logs(self):
        def transport(*args):
            return 403, {}, json.dumps({"message": f"fixture {TOKEN} {JWT}"}).encode()

        redact.register(JWT)
        with self.assertRaises(github.GitHubError) as caught:
            github.Client(API, None, transport).req("GET", "/zen")
        stream = io.StringIO()
        with redirect_stdout(stream):
            logjson.line(RID, reason_code=f"fixture {TOKEN} {JWT}")
            logjson.line(RID, reason_code="unrecognized fragment ghs_x")
        first, second = stream.getvalue().splitlines()
        self.assertEqual(json.loads(first)["reason_code"], "fixture [REDACTED] [REDACTED]")
        self.assertEqual(second, f"LOG-SCRUB-FAIL {RID}")
        for canary in (TOKEN, JWT):
            self.assertNotIn(canary, str(caught.exception))
            self.assertNotIn(canary, stream.getvalue())
        self.assertIn("[REDACTED]", str(caught.exception))

    def test_message_blob_secret_scan_and_commit_attribution_before_mint(self):
        cases = [
            ("secret_scan", {"message": f"{TOKEN}\n{TRAILER}\n"}),
            ("attribution_model", {"message": "Agent: Claude (other-model, Argus lane)\n"}),
            ("attribution", {"message": f"{TRAILER}\n{TRAILER}\n"}),
            ("attribution", {"message": f"{TRAILER}\nText after trailer\n"}),
        ]
        for code, args in cases:
            with self.subTest(code=code, args=args):
                self.fixture = PlanFixture().add({"readme.txt": b"hello"}, **args)
                self.refused(code)
        self.fixture = PlanFixture().add({"readme.txt": TOKEN.encode()})
        self.refused("secret_scan")

    def test_K1_exact_author_and_committer(self):
        bad = (
            "Someone Else <human@example.invalid>",
            "gobha-me <owner@example.invalid>",
            IDENT.replace("@users.", "@other."),
            IDENT.lower(),
            IDENT.replace("lane) <", "lane)  <"),
            IDENT.replace("Claude", "Claudé"),
            IDENT.replace("Claude", "Claude\u0301"),
        )
        for field in ("author", "committer"):
            for identity in bad:
                with self.subTest(field=field, identity=identity):
                    self.fixture = PlanFixture().add({"readme.txt": b"hello"}, **{field: identity})
                    self.refused("identity")

    def test_K8_commit_date_checked_before_mint(self):
        for field in ("author_date", "commit_date"):
            for date in ("1700000000 +9999", "999999999999 +0000", "1700000000 +2360", "1700000000 0100"):
                with self.subTest(field=field, date=date):
                    self.fixture = PlanFixture().add({"readme.txt": b"hello"}, **{field: date})
                    self.refused("commit_shape")
        for offset in ("+2359", "-1200"):
            with self.subTest(offset=offset):
                self.fixture = PlanFixture().add({"readme.txt": b"hello"}, author_date=f"1700000000 {offset}",
                                                 commit_date=f"1700000000 {offset}")
                self.assertEqual(self.fixture.run(self.root)["head_sha"], self.fixture.tip)

    def test_T29_reported_ids_do_not_control_ref_or_replayed_bytes(self):
        manifest = self.fixture.manifest()
        manifest.update(base_sha=OTHER, head_sha=OTHER, blobs=[OTHER], reported_ids=[OTHER])
        manifest["commits"][0]["reported_id"] = OTHER
        manifest["trees"] = {str(i): raw for i, raw in enumerate(manifest["trees"].values())}
        api = StubGitHub(self.fixture.base)
        self.assertEqual(self.fixture.run(self.root, api=api, manifest=manifest)["head_sha"], self.fixture.tip)
        self.assertEqual(api.writes[-2][3]["sha"], self.fixture.tip)

    def test_T29_missing_duplicated_reordered_or_extra_commits(self):
        self.fixture.add({"src/sample.py": b"print(43)\n"})
        first, second = self.fixture.commits
        with_extra = PlanFixture().add({"src/sample.py": b"print(42)\n"}).add(
            {"src/sample.py": b"print(43)\n"}).add({"src/sample.py": b"print(44)\n"})
        for rows, code in (
            ([], "commit_count"), ([first], "head_mismatch"), ([first, first], "nonlinear"),
            ([second, first], "nonlinear"), ([second], "nonlinear"), (with_extra.commits, "head_mismatch"),
        ):
            with self.subTest(count=len(rows), code=code):
                manifest = (with_extra if rows is with_extra.commits else self.fixture).manifest()
                manifest["commits"] = rows
                self.refused(code, manifest=manifest, blobs=with_extra.blobs)

    def test_T29_forged_base_missing_tree_wrong_blob_and_wrong_head(self):
        manifest = self.fixture.manifest()
        self.refused("base_mismatch", manifest=dict(manifest, base_commit_b64=b64(b"wrong base")))
        self.refused("manifest_missing_tree", manifest=dict(manifest, trees={}))
        self.refused("blob_id_mismatch", blobs=dict.fromkeys(self.fixture.blobs, b"alternate content"))
        forbidden_head = PlanFixture().add({".github/notes.txt": b"fixture"}).tip
        self.refused("head_mismatch", bundle=bundle_header(self.fixture.base, forbidden_head))

    def test_T29_swapped_blobs_and_nonlinear_history(self):
        self.fixture = PlanFixture().add({"first.txt": b"first", "second.txt": b"second"})
        first, second = self.fixture.blobs
        self.refused("blob_id_mismatch", blobs={first: b"second", second: b"first"})
        for parents in ([OTHER], [self.fixture.base, OTHER]):
            with self.subTest(parents=parents):
                self.fixture = PlanFixture().add({"first.txt": b"first"}, parents=parents)
                self.refused("nonlinear")

    @known_red("ISSUE-DRAFT-07")
    def test_T33_source_owner_change_fails_constant_check(self):
        with patch.object(constants, "OWNER", "another"):
            with self.assertRaises(appauth.MintError):
                appauth.assert_constants()

    @known_red("ISSUE-DRAFT-07")
    def test_T33_source_permissions_change_fails_constant_check(self):
        with patch.object(constants, "TOKEN_PERMISSIONS", dict(PERMS, issues="write")):
            with self.assertRaises(appauth.MintError):
                appauth.assert_constants()

    def reject_request_with_changed_constant(self, name, value):
        api = StubGitHub(self.fixture.base)
        with patch.object(constants, name, value):
            try:
                with self.assertRaises(appauth.MintError):
                    self.fixture.run(self.root, api=api)
            finally:
                self.assertEqual(len(api.mint_posts), 0, "changed constant allowed token POST")

    @known_red("ISSUE-DRAFT-07")
    def test_T33_source_owner_change_blocks_token_post(self):
        self.reject_request_with_changed_constant("OWNER", "another")

    @known_red("ISSUE-DRAFT-07")
    def test_T33_source_permissions_change_blocks_token_post(self):
        self.reject_request_with_changed_constant("TOKEN_PERMISSIONS", dict(PERMS, issues="write"))

    def test_bound_copy_of_constant_is_checked_before_token_post(self):
        for name, value in (("OWNER", "another"), ("TOKEN_PERMISSIONS", dict(PERMS, issues="write"))):
            with self.subTest(name=name), patch.object(appauth, name, value):
                api = StubGitHub(self.fixture.base)
                with self.assertRaises(appauth.MintError):
                    appauth.assert_constants()
                with self.assertRaises(appauth.MintError):
                    self.fixture.run(self.root, api=api)
                self.assertEqual(api.mint_posts, [])


class RuntimeEndpointTests(unittest.TestCase):
    def test_K5_denied_requests_never_reach_transport(self):
        requests = (
            ("PUT", PROJECT + "/pulls/1/merge", True), ("POST", "/graphql", True),
            ("PATCH", PROJECT + "/git/refs/heads/main", True),
            ("DELETE", PROJECT + "/git/refs/heads/main", True),
            ("POST", PROJECT + "/pulls/1/reviews", True),
            ("GET", "https://example.invalid/zen", True),
            ("POST", PROJECT + "/git/refs", False),
            ("GET", PROJECT + "/git/ref/heads/one/../two", True),
            ("GET", PROJECT + "/git/ref/heads/one//two", True),
        )
        for method, path, authenticated in requests:
            with self.subTest(method=method, path=path):
                with patch.object(github, "urllib_transport", side_effect=AssertionError("unexpected network")) as transport:
                    auth = ("token", TOKEN) if authenticated else None
                    with self.assertRaises(github.GitHubError) as caught:
                        github.Client(API, auth).raw(method, path)
                    self.assertEqual(caught.exception.status, 0)
                    transport.assert_not_called()
