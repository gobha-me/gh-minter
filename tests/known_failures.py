"""Keep each known failing assertion visible and individually runnable."""

import os
import re
import unittest


PLACEHOLDER = re.compile(r"ISSUE-DRAFT-(?:0[1-9]|NEW-[1-9][0-9]*)")


def known_red(placeholder):
    if not PLACEHOLDER.fullmatch(placeholder):
        raise ValueError(f"invalid known-failure placeholder {placeholder!r}")

    def decorate(test):
        test.__ghm_known_red__ = placeholder
        if os.environ.get("GHM_XFAIL_OFF") == "1":
            return test
        return unittest.expectedFailure(test)

    return decorate
