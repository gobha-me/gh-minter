"""T26. Disable push guards in isolated Python children and require test failures."""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
REQUEST = "test_requests.RequestTests."
SERVER = "test_server.HandlerTests."


@dataclass(frozen=True)
class Mutation:
    label: str
    module: str
    original: str
    replacement: str
    test: str


MUTATIONS = (
    Mutation("T5 default branch", "replay", 'if not default or default == meta["branch"]:',
             "if not default:", REQUEST + "test_T5_default_branch"),
    Mutation("T6 rebuilt branch", "validate", 'if meta["branch"] != expected_branch(meta["repo"], meta["issue"], meta["slug"]):',
             "if False:", REQUEST + "test_T6_branch_must_match_rebuilt_name"),
    Mutation("T7 existing ref", "replay", 'if matching_claude_refs(client, repo, meta["issue"]):',
             'if len(matching_claude_refs(client, repo, meta["issue"])) > 1:',
             REQUEST + "test_existing_issue_refs_also_prevent_replay_writes"),
    Mutation("T8 sibling issue branch", "replay", 'if matching_claude_refs(client, repo, meta["issue"]):',
             'if any(row["ref"] == "refs/heads/" + meta["branch"] for row in matching_claude_refs(client, repo, meta["issue"])):',
             REQUEST + "test_existing_issue_refs_also_prevent_replay_writes"),
    Mutation("T9 stale public base", "replay", 'if default_tip(client, meta["repo"], default) != meta["base_sha"]:',
             "if False:", REQUEST + "test_T9_stale_base_before_handoff"),
    Mutation("T9 stale authenticated base", "replay",
             'if default_tip(client, repo, default) != meta["base_sha"] or plan["base_sha"] != meta["base_sha"]:',
             'if plan["base_sha"] != meta["base_sha"]:', REQUEST + "test_T9_tip_change_before_replay_blocks_all_writes"),
    Mutation("T9 plan base", "replay",
             'if default_tip(client, repo, default) != meta["base_sha"] or plan["base_sha"] != meta["base_sha"]:',
             'if default_tip(client, repo, default) != meta["base_sha"]:', REQUEST + "test_replay_plan_base_must_equal_request_base"),
    Mutation("T10 two refs", "bundle", "if len(refs) != 1:",
             "if not refs:", REQUEST + "test_T10_two_refs"),
    Mutation("T11 duplicate issue", "replay", 'if matching_claude_refs(client, repo, meta["issue"]):',
             'if len(matching_claude_refs(client, repo, meta["issue"])) == 1:',
             REQUEST + "test_existing_issue_refs_also_prevent_replay_writes"),
    Mutation("T12 busy", "server", "if not State.lock.acquire(blocking=False):",
             "if not State.lock.acquire(blocking=False) and False:",
             SERVER + "test_T12_concurrent_second_request_is_busy_before_token_post"),
    Mutation("create ref conflict", "replay", "if st == 422:\n        raise Refuse(\"ref_exists\")",
             "if False:\n        raise Refuse(\"ref_exists\")", REQUEST + "test_ref_create_conflict_does_not_open_pr"),
    Mutation("prerequisites", "bundle", "if prereqs != [base_sha]:",
             "if False:", REQUEST + "test_prerequisite_vector_version_and_header_cap"),
    Mutation("linear commits", "engine", 'if c["parents"] != [prev_id]:',
             "if False:", REQUEST + "test_T29_swapped_blobs_and_nonlinear_history"),
    Mutation("commit SHA equality", "replay", 'if r.get("sha") != c["id"]:',
             "if False:", REQUEST + "test_T24_T25_each_sha_mismatch_stops_before_ref_and_revokes"),
)


CHILD = """
import importlib.abc
import importlib.util
from pathlib import Path
import sys
import unittest

module, source, old, new, name = sys.argv[1:]


class MutationLoader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == module:
            return importlib.util.spec_from_loader(fullname, self, origin=source)
        return None

    def exec_module(self, loaded):
        text = Path(source).read_text()
        if text.count(old) != 1:
            raise RuntimeError("mutation anchor must occur once")
        exec(compile(text.replace(old, new, 1), source, "exec"), vars(loaded))


sys.path.insert(0, str(Path.cwd() / "tests"))
if module:
    sys.meta_path.insert(0, MutationLoader())
suite = unittest.defaultTestLoader.loadTestsFromName(name)
result = unittest.TextTestRunner(verbosity=2).run(suite)
if result.testsRun != 1 or result.skipped or result.errors:
    sys.exit(2)
sys.exit(0 if result.wasSuccessful() else 1)
"""


def run(test, mutation=None):
    if mutation is None:
        args = ["", "", "", ""]
    else:
        args = ["ghminter." + mutation.module, str(ROOT / "ghminter" / (mutation.module + ".py")),
                mutation.original, mutation.replacement]
    return subprocess.run([sys.executable, "-c", CHILD, *args, test], cwd=ROOT,
                          env={"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C"},
                          capture_output=True, text=True, timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true", help="show mutant failure details")
    options = parser.parse_args()
    baselines = {test: run(test) for test in dict.fromkeys(m.test for m in MUTATIONS)}
    bad = 0
    for mutation in MUTATIONS:
        baseline = baselines[mutation.test]
        if baseline.returncode != 0:
            print(f"INVALID {mutation.label}: baseline did not pass\n{baseline.stderr}")
            bad += 1
            continue
        mutant = run(mutation.test, mutation)
        if mutant.returncode == 1:
            print(f"KILLED {mutation.label}")
            if options.verbose:
                print(mutant.stderr, end="")
        else:
            print(f"{'SURVIVED' if mutant.returncode == 0 else 'INVALID'} {mutation.label}\n{mutant.stderr}")
            bad += 1
    print(f"{len(MUTATIONS) - bad}/{len(MUTATIONS)} mutations killed")
    return int(bad != 0)


if __name__ == "__main__":
    sys.exit(main())
