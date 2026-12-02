# gh-minter independent tests session

**STATUS: BLOCKED**

- Agent identity from this worktree is `Codex (gpt-6.2-sol)`. The session exposes GPT-6 family information and does not report an independent model variant or reasoning effort. The worktree identity supplies the variant label.
- Branch `tests/initial`. Local HEAD is `ea0236737862d73b6b77671962c1e94eda14f98d`, tree `c697c4acc596d8088c952d769c1a6408e3237653`.
- The suite is in the working tree under `tests/`. `git add -- tests` exited 128 when Git tried to create `.git/index.lock` on the read-only filesystem. A local commit requires a writable Git directory. The configured author and committer both resolve to the Codex agent identity.

## Coverage

| IDs | Checks |
| --- | --- |
| T1, T2, T3, T4, T21 | Exact permission and repository echoes, synthetic canary redaction, revocation on refusal, retry count and deadline |
| T5, T6, T7, T8, T9, T10, T11, T12 | Default branch, rebuilt branch, existing and sibling refs, stale base, multiple bundle refs, duplicate issue, concurrent request and pre-mint refusal |
| T16, K5, Q4 | Pinned REST allowlist, static capability boundaries, P8 literals, 28 AST mutation cases and runtime rejections before transport |
| T24, T25 | Independent Git-object SHA oracle, and blob, tree and commit SHA mismatch refusals before ref creation |
| T26 | Fourteen push-guard mutations, each with a green control and a failing mutated test |
| T28, T29, P1 | Unpack CLI and credential environment, keyed import and execution boundary, manifest object recomputation, chain and head integrity |
| T30, P2, G1 | Protected paths and both sides of renames and type changes, path hygiene, Git modes, canonical order, Unicode and case collisions |
| T31, P4, F2, K4 | Built-in path floor for both reference matrices, case-insensitive config additions and tighten-only caps |
| T32, P6, K8 | Metadata shape, character sets, lengths, trailer attribution, rebuilt branch, timestamps and timezone bounds |
| T33, P8, T0b | Startup config refusal, changed constants and token POST, and the startup-only smoke route boundary |
| T34, T35, P9, G2, G3 | Header prerequisites, real thin bundles, readiness of the base, credential-free local fetch seam, Git fsck and file protocol scope |
| T36 | Handoff publish and cleanup, cap enforcement, regular files, valid request IDs and Git child timeout |
| K1, K2, K3, K6 | Exact identity, lazy TLS setup and idle connection, size-before-read, and checked-in CI exec lint |
| W1, W2 | Checked-in CI grace period, empty discovery, mandatory audit file and both steps executing when present |

The suite also checks liveness and readiness, request authentication, public repository state, aggregate byte and file caps, secret scanning and fixed PR footer placement.

## Failing on the bootstrap tree

All assertions below are active in discovery.

| IDs | Observed evidence |
| --- | --- |
| T4 | With the fake clock and a seven-second delay, revocation probes start at 0, 7, 14 and 15 seconds. The last starts at the deadline. `appauth.py` tests `clock() > deadline` before issuing the probe. |
| T7, T8, T11 | For exact, sibling and multiple matching issue refs, the transport records one installation-token POST. Matching refs are queried in authenticated replay. Each scenario prevents replay writes. |
| T30 | The keyed tree parser accepts entries ordered `z-last`, then `a-first`. The Git fsck test independently refuses a bundle with a noncanonical tree. |
| T31, P4, F2 | The code floor permits `src/venice/testing/helpers.py`, `scripts/run_tests.sh`, `FooTest.java` and `.gitattributes`. The specific K4 floor cases pass. |
| T32, P6 | Issue `0` passes metadata validation. Space- and tab-indented `Agent:` and `Forge-Action:` lines pass body validation. |
| T33, P8 | Replacing either `constants.OWNER` or `constants.TOKEN_PERMISSIONS` after import leaves `appauth.assert_constants()` successful and allows one token POST. Replacing the bound copies in `appauth` does trigger the assertion. |
| T35 | Unpacking local bundles with a neutral symlink, gitlink or case-collision tree publishes a manifest. The keyed policy tests separately verify refusal of those inputs. |
| T36, P1 | Reading a regular blob through a symlinked `objects/` directory succeeds. Symlinks at the opened file itself are refused. |

## Coverage limits

- T22, T23 and T27 are cluster-level and are not covered.
- T13, T14, T15, T17, T18, T19 and T20 are not mapped to assertions because their PLAN definitions were absent from the supplied material. W5 is wrapper-side. W3 and W4 have no test cases in the supplied tests addenda. K7 has no case in the supplied r3 matrix.
- T28 covers flags, environment and execution boundaries locally. Actual pod mount visibility is unverified.
- K2 includes a loopback TCP test that skips on this sandbox's socket permission error. The TLS listener configuration test ran locally.
- K3 uses a real small bundle with a simulated oversized Git object-size response. It checks that the blob read never starts and measures the Python process's peak RSS. It does not measure unpacking a compressed oversized blob.
- T35 uses real Git bundles for duplicate and unsorted ordinary tree entries. Traversal and protected metadata names are supplied to the policy checks as path bytes. No pack with those path names is generated.

## Reproduce

From the worktree root with Python 3.13 and Git available:

```sh
python -m unittest discover -s tests -v
python tests/audit_endpoints.py
python tests/mutate_guard.py
PYTHONPATH=tests python -m unittest -v test_ci.EndpointAuditTests test_ci.WorkflowTests
```

Use `python3.13` on this box, which has no `python` executable on PATH. The TLS fixtures are a public test certificate and a disposable localhost TLS key. App JWT and token operations use synthetic values and offline transports.

The local Python 3.13.5 run discovered 68 tests and reported 22 failing cases across the rows above, zero errors and one TCP skip. The endpoint audit passed with 13 approved templates. All 28 reference endpoint mutations were rejected as AST inputs, and the guard runner killed 14 of 14 mutants.
