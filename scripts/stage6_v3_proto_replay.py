"""Scratch (branch s6-v3-proto): the post-hoc replay of a candidate change to D-085's method, run by the replay harness
itself. The harness is scripts/stage6_v2_replay.py (with scripts/stage6_union_explore.py) as committed on branch
s6-union-explore at cd599c0, vendored byte-identical beside this script and run unchanged, except that

- its outputs go to $LWT_DATA_ROOT/data/stage6-v3-proto/<TAG>/ (not data/stage6-v2-replay/<TAG>/);
- `compare` also compares the unscoped union (arms scoped_union, union and v2, not only scoped_union and v2; or the
  arms in $LWT_COMPARE_ARMS, comma-separated, when every earlier replay has them); and
- its swaps, ladders and table rows are lwt.stage6_records' (EXTENSIONS and LADDERS: scoped_union_top1, v2_top1 and
  any further ladder beside the others), so they are new arms, not recorded ones.

Commands and arguments are the harness's (`--tag T [--earlier E] <command> [--bundle B]`). Run it as the harness is
run: this checkout's `lwt` on PYTHONPATH (scripts/env.sh), and for `predict`, `score`, `diffs` and `compare`, a
private_evaluation that is the registry that scored the bundle. No model is called; CodeQL runs through CodeQLRunner.

The harness's two files are vendored on course-release-v2, whose history does not contain cd599c0:
scripts/vendored.json records each file's source commit, git blob and SHA-256; tests/test_vendored_scripts.py checks
the paths and both digests. This script imports them from its own folder and needs no git history. The recorded replay
ran this wrapper at 28be32d, last changed at 43cc01b, which instead copied the same two files once from git (`git show
cd599c0:scripts/<file>`) into $LWT_DATA_ROOT/data/stage6-v3-proto/harness-cd599c0/ and imported them from there, the
loader that 5445ced introduced; that copy has the same SHA-256s.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def main() -> int:
    sys.dont_write_bytecode = True                         # no __pycache__ beside the vendored files
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import stage6_v2_replay as replay
    from lwt.stage6_records import EXTENSIONS, LADDERS
    replay.base = lambda p: p.data / "data" / "stage6-v3-proto"
    compare = replay.compare
    arms = tuple(os.environ.get("LWT_COMPARE_ARMS", "scoped_union,union,v2").split(","))  # every one in both tags
    replay.compare = lambda p, bundle: compare(p, bundle, arms=arms)
    methods = tuple(n for n in LADDERS if n != "gated_builtin")       # v2 and its ablation ladders, in order
    replay.SWAPS, replay.LADDER_NAMES = EXTENSIONS, tuple(LADDERS)
    replay.TABLE_ARMS = ("original", "none", "builtin", "learned", "hand_written", "union", "scoped_union",
                         *(a for a in EXTENSIONS if a not in ("scoped_union", "union")), *methods, "gated_builtin")
    replay.HEADLINE = ("original", "gated_builtin", *methods, "scoped_union",
                       *(a for a in EXTENSIONS if a not in ("scoped_union", "union")), "union", "builtin", "none")
    return replay.main()


if __name__ == "__main__":
    sys.exit(main())
