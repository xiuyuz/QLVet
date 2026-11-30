# AGENTS.md: instructions for coding agents

This repository is the artifact of QLVet, a memory of contrast-tested protection rules for LLM-written CodeQL queries.
`README.md` describes the project and maps each reported table and figure to its summaries; `REPRODUCE.md` gives each reproduction step.

## Where to start

1. Set up the pinned environment and run the offline tests:

       scripts/bootstrap.sh                               # uv, Python 3.11.18, CodeQL 2.22.2 and codeql-lsp-mcp under $LWT_DATA_ROOT
       source scripts/env.sh                              # activate them; run each command from the repository root
       python -m pytest -q -m "not codeql and not live"   # offline tests without CodeQL (about 7 minutes)
       python -m pytest -q -m codeql                      # the CodeQL toolchain tests (about an hour)

   To skip the CodeQL tests, name both markers: a bare `-m "not codeql"` replaces the default `-m 'not live'` and runs the two tests that call models.
2. Read the reported numbers from the summaries in `results/`.
3. Reruns (`REPRODUCE.md`, steps 2 to 11) need the study's data root or a new one of 300 GB or more, both subscription CLIs, and hours to days of model calls and CodeQL.

## Rules

- **No paid API calls.** `billing.api.live_enabled` is false in `configs/project.yaml`. Model calls go only through the subscription CLIs (Claude Code, Codex), through the project's runner.
- **No GPU.** CodeQL runs on CPUs only, with explicit `--threads` and `--ram`, and at most `execution.max_codeql_concurrency` jobs at a time.
- **Never run upstream QLCoder (`upstream/qlcoder`) unmodified on the host.** Its Codex backend overwrites `~/.codex/config.toml`, can switch the Codex login to API-key mode, and disables the sandbox. The adapted version is in `src/lwt/`, and a test keeps `upstream/qlcoder` byte-identical to its pinned commit.
- **Experiment agents run only through `lwt.harness`**, in workspaces under `$LWT_DATA_ROOT/runs`, outside this repository, with the same clean setup in each condition and CLI-native confinement (Claude Code `--restricted`, and a Codex permission profile that denies the repository, other runs and data).
- **Model output is never ground truth.** Labels come from construction rules and blind model checks, with disputed rows resolved by execution or by reading the pinned source.
- **Leave the global CLI setup alone** (`~/.codex`, `~/.claude`), and stop only the process groups that a run started; never kill by process name.
- **Large and machine-specific state lives under `$LWT_DATA_ROOT`**, never in the repository. Credentials live only in `$LWT_DATA_ROOT/secrets`; never print, log or commit them.

## Layout

    src/lwt/              the method: QLVet, the adapted QLCoder and the scorer
    prompts/, configs/    the agents' prompts; subjects, targets, models and limits
    scripts/              environment setup and the experiment drivers
    upstream/, vendor/    QLCoder, pinned (do not edit); codeql-lsp-mcp's lock file and patch; one pinned wheel
    results/              the summaries behind the reported numbers, and the table generators (results/tables/)
    reports/              the records that the experiments wrote
    tests/, fixtures/     the offline tests and their Java fixtures
