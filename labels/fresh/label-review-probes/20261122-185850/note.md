Not a valid probe. gpt-6-luna ran all five commands as login shells (`/bin/sh -lc`), and each failed before running
(exit 2, no output): a login shell fails when the home is denied (review S1-015). The blind check's first command in
the run of 17:48 failed the same way before the model switched to `sh -c`. `label_review.sh` now sets
`allow_login_shell=false`, as `lwt.harness` does, and the probe of 19:01:25 (`../20261122-190125/`) is the valid one.
