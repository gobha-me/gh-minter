# gh-minter

In-cluster GitHub App broker that opens a pull request from a git bundle. The
Claude authoring lane never holds a GitHub token: it hands this service a bundle
and a request, and gets a pull request back.

License: Apache-2.0.

This repository holds the minter source, the image, and CI. Deploy-time
configuration, credentials, and cluster objects live outside this tree and are
not copied into the image.

## Design: two processes, one image

The image has two subcommands. They run as two separate processes with
different users, and only one of them ever sees the App key.

- `serve` (keyed). Authenticates the caller with a constant-time compare of
  `sha256(bearer)` against hashes supplied at deploy time, validates the request,
  mints a downscoped installation token, replays the commits over the Git Data
  API, creates a create-only ref, opens the pull request, and revokes the token
  with a bounded deadline. It never execs git and never opens a bundle with a
  parser it did not write: object parsing is pure Python in this process.
- `unpack` (unkeyed). The only process that runs git. It has no App key, no TLS
  key and no config, and the subcommand has no flag that accepts one. Git runs on
  a throwaway bare repository with `transfer.fsckObjects`, `fetch.fsckObjects`,
  `receive.fsckObjects`, hooks disabled, `protocol.allow=never` (with the minimum
  per-command exception for the one local bundle file), no checkout, no worktree,
  no submodules or filters, a clean environment, and no credentials. Each request
  is killed after 120 s, and object sizes are checked before anything is read.

### Handoff

The two processes share one directory (`--handoff`). The keyed side writes
`in/<request_id>/{bundle,meta.json}` by atomic rename; the unpacker writes
`out/<request_id>/manifest.json` and `objects/` by atomic rename and removes the
request directory. The unpacker returns raw material, not conclusions: raw commit
bytes, raw tree bytes, raw blob bytes. The keyed side treats all of it as
untrusted data, recomputes every object id itself, runs the whole policy on the
structure it parsed, and replays exactly that same in-memory structure. The id of
every commit GitHub returns must equal the locally recomputed id before the ref
is created.

### Policy (all in code)

- Bundle prerequisites must be exactly `[base_sha]`; `base_sha` must equal the
  live default-branch tip. The base objects come from a token-less depth-1 fetch
  of the public repository (public repositories only).
- Per commit, a recursive tree diff with renames off, evaluated on the old and the
  new path of every entry including deletes. `^\.github(/|$)` is refused
  case-insensitively, as are `.git` components, empty, `.` and `..` components,
  backslashes, NUL, non-UTF-8 names, and case-colliding names. Only modes 100644
  and 100755 are accepted and a mode flip is refused.
- A built-in floor of harness and test paths. Configuration can add refusals and
  lower caps; it can never remove a built-in refusal or raise a cap.
- Identity is an allowlist of exactly one lane identity: author and committer of every
  commit must equal the fixed lane name and no-reply email in `constants.py`.
- Every GitHub call goes through one client that enforces a runtime allowlist of
  (method, path) pairs; merge, GraphQL, ref delete/patch and anything else is refused
  before it reaches the transport.
- Dates and timezones of every commit are validated before any token is minted.
- Strict charsets and lengths for `model`, `slug`, `issue`, `repo`, `lane_id`,
  `run_id`, `title` and `body`. The branch name is rebuilt from validated fields
  and compared, never parsed. Every commit message must end with
  `Agent: Claude (<model>, Argus lane)`; the pull request footer is appended last
  and adds `Forge-Action: gh-minter <request_id>`.
- The owner `gobha-me` and the permission set
  `{contents: write, pull_requests: write}` are constants, asserted at start-up
  and again per request before the token POST. A configuration that sets them,
  or any unknown key, fails start-up. The token is never returned or logged.

## Endpoints

- `POST /v1/pr` (bearer required)
- `GET /livez` process is up, no network (liveness)
- `GET /healthz` readiness, includes a GitHub egress self-test

## Image

`Dockerfile` is `FROM python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3`
(python:3.13-slim-bookworm, digest-pinned) plus `git`. Code is baked in with
`/app/SHA256SUMS.code`, which the entrypoint verifies. CI publishes
`ghcr.io/gobha-me/gh-minter@sha256:<digest>` (see `image-digest.txt` on a main
publish). Pin that attested digest, never a tag.

Entry points:

- `python -m ghminter --selfcheck-no-config` prints `REFUSED-NO-CONFIG` and exits 0
- `python -m ghminter serve --config PATH --key PATH --tls-cert PATH --tls-key PATH --handoff DIR [--listen ADDR]`
- `python -m ghminter unpack --handoff DIR`

`config.example.json` lists the configuration keys with placeholders only.

### Rebuild cadence

`publish` rebuilds on a monthly schedule, which re-runs the apt install and so
picks up Debian security updates to `git`. After a Debian security advisory for
`git`, merge a reviewed change to `REBUILD` to trigger a rebuild; there is no
manual trigger. Every rebuild produces a new digest, which has to be re-pinned.

## CI

- `ci` runs the byte-compile, self-check, pin lint and an AST lint that keeps exec-capable
  code out of everything but `unpacker.py`, plus the unit tests and the endpoint audit.
  Missing tests pass only until 2026-12-09 23:59:59 UTC; once `tests/` exists the audit is
  required. Read-only, on pull requests and on `main`.
- `build` builds and smokes the image, read-only, on pull requests and on `main`.
- `publish` is the only write-capable workflow: `push` to `main` and a monthly
  `schedule` only, no `workflow_dispatch`. It publishes the digest and attests it.

## Limits

Public repositories only. The allowlist is supplied at deploy time.
