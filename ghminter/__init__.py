"""gh-minter: in-cluster GitHub App broker that opens a pull request from a git bundle.

The lane never holds a GitHub token. One image, two subcommands: `serve` (keyed; mints a
downscoped token, replays validated commits, opens the PR, revokes; never execs git) and
`unpack` (unkeyed; the only process that runs git).
"""

__version__ = "0.2.0"
