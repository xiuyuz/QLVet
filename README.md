# QLVet: a memory of contrast-tested protection rules for LLM-written CodeQL queries

This is the artifact of a course project (CS6215, Fall 2026) on the protection rules of LLM-written CodeQL queries for Java path traversal (CWE-22).
A protection rule is the part of a taint query that decides which checks make untrusted data safe.
[QLCoder](https://github.com/neuralprogram/QLCoder), the LLM agent that we build on, accepts a query once it passes a pair test on a CVE's vulnerable and fixed versions, which leaves the rule largely unchecked.
Our method, QLVet, keeps a memory of protection rules, storing a rule only if it outperforms CodeQL's built-in rule on contrast tests (labelled edits of the fix it was written for).
It reuses stored rules in two modes: rule swap installs a stored rule in a new query, and extend-then-verify adds stored rules for helper checks to CodeQL's built-in rule and keeps the result only if it passes the pair test.
The static-analysis baseline is standard [CodeQL](https://github.com/github/codeql) (its TaintedPath and ZipSlip queries).
The course report is submitted separately.

## Main results

- QLCoder passes the pair test on up to 35 of 40 CVEs, compared with 2 for standard CodeQL, yet the queries it accepts raise false alarms in 49 of 92 verdicts on safe variants of their own CVEs.
- On held-out CVEs, QLVet (rule swap) completes 11 of 35 edit pairs (both a safe program and its unsafe one-edit copy judged right), compared with 22 for QLCoder.
- QLVet (extend-then-verify), designed after that result, completes 31 of the same 35 pairs, but on three fresh CVEs it completes more pairs than QLCoder on only one.

## Repository layout

| Folder | What it holds |
|---|---|
| **The method** | |
| `src/lwt/` | QLVet and the adapted QLCoder: rule isolation, contrast tests, the rule memory and its admission, rule swap, extend-then-verify, and the scorer |
| `prompts/` | the prompts of the agents and of the blind label checkers |
| `configs/` | the subjects and targets, the models, the limits and the pinned tools |
| **Running it** | |
| `scripts/` | environment setup (`bootstrap.sh`, `env.sh`) and the driver of each experiment |
| `upstream/`, `vendor/` | QLCoder at a pinned commit (unmodified); the lock file and one patch for codeql-lsp-mcp, which the bootstrap fetches at a pinned commit and builds; and one pinned wheel |
| **Results** | |
| `results/` | the summaries behind each reported table and figure, and the study's table generators (`results/tables/`) |
| `reports/` | the records that the experiments wrote (runs, verdicts, the rule memory, the scale check) |
| `private_evaluation/`, `labels/` | the label registries: the development labels, and those that scored the main study, its extension and the fresh test |
| **Tests** | |
| `tests/`, `fixtures/` | the offline tests and their small Java programs |

`REPRODUCE.md` gives each reproduction step, and `AGENTS.md` instructs coding agents.

## Setup

The project runs on Linux x86-64 with CPUs only, and needs git, a JDK 17, and Node.js 20.20.2 with npm 10.8.2 (the versions that the bootstrap checks).

    scripts/bootstrap.sh       # installs uv, Python 3.11.18, CodeQL 2.22.2 and codeql-lsp-mcp under $LWT_DATA_ROOT
    scripts/provision_cli.sh   # installs the pinned Claude Code and Codex CLIs
    source scripts/env.sh      # activates them; run each command from the repository root

Model calls go only through the Claude Code and Codex subscription CLIs; the project makes no paid API calls.
`LWT_DATA_ROOT` (default `~/qlvet-data`) holds all large state, and the study's records name it as `$LWT_DATA_ROOT`.

## Reproducing the results

1. **Offline tests**: `python -m pytest -q -m "not codeql and not live"` (about 7 minutes; no data root, model or network).
2. **Reported numbers**: each table and figure of the report comes from the summaries in `results/`, as listed below.
3. **Reruns**: `REPRODUCE.md` gives each step. Reruns use both CLIs over hours to days, and scoring reads the label registries. Step 8, the replication of QLCoder, builds its own records from public sources; the other reruns also read the study's data root (about 2 TB, not published).

| Table or figure | Summaries in `results/` | Step in `REPRODUCE.md` |
|---|---|---|
| Table 1: the contrast tests of one fix | none (the forms that `src/lwt/contrast.py` builds) | none |
| Table 2: the studies and their agent calls | `usage_table.md`, `gpt_checker_usage.csv`, `replication_results.md`, `v2_tables_28be32d.md` | `scripts/usage_table.py` over the ledger, and `scripts/gpt_checker_usage.py` |
| Table 3: admission of stored rules | `tab_library.tex`, `tab_costs.tex` | 3 |
| Table 4: transfer to held-out CVEs | `main-*`, `extra-*`, `tab_all_targets.tex`, `tab_heldout_*.tex`, `v2_tables_28be32d.md` | 2 to 4, 6, 7, 9 |
| Table 5: the fresh test | `fresh_numbers_criterion_export.md`, `fresh_standard.md`, `fresh_criterion_installed.md`, `fresh_criterion_factoring.md`, `tab_extend_fresh.tex` | 10, 11 |
| Figure 2: the running example | none (`reports/memory/reference_rule.csv`) | none |
| Figure 3: the replication | `replication_results.md`, `condition_s.csv` | 8 |
| Figure 5: the accepted queries on the development variants | `protocol_a/q-*.csv` | 8 (`scripts/protocol_a.py`) |
| Figure 6: the scale check | `scale_check.csv`, `scale_check.md` | 5 |
| Figure 7: extend-then-verify on the runs that shaped it | `v2_tables_28be32d.md` | 9 |
| Figure 8: the jLEMS code | `jlems_method_level_note.md` | 10 |

Figure 1 is a diagram, and Figure 4's counts come from `tab_library.tex`, `main-report.md` and `v2_tables_28be32d.md`.

## Not included

- The study's data root (about 2 TB of CodeQL databases, run workspaces and subject checkouts), which the full reruns rebuild.
- The development records (decision log, reviews, agent transcripts) and the course report.

## Licenses

This project's own code is released under the MIT License (`LICENSE`).
QLCoder (`upstream/qlcoder`) and codeql-lsp-mcp keep their own licenses (QLCoder: MIT), the vendored PyPika wheel is Apache-2.0, and the CodeQL CLI, which the bootstrap downloads, follows GitHub's CodeQL terms.
