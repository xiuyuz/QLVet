# Upstream audit: QLCoder @ b879ac2

- Audited 2026-11-11.
- Upstream: https://github.com/neuralprogram/QLCoder, commit
  `b879ac2c90aac7fcc0b2e73caf117c2a12bf20e9` (2026-08-28, MIT), vendored
  pristine at `upstream/qlcoder`. The pins are in `upstream/PROVENANCE.json`.
- Method: read-only code reading by the main session and a delegated audit
  pass, plus read-only CSV checks. No upstream code was executed.
- Claims marked ✔ were spot-checked by the main session at the cited lines.
- **[I]** marks an inference about external CLI or library behaviour that we
  have not verified.
- Paths are relative to `upstream/qlcoder/src`. `qse` means
  `query_subagents_evaluation.py`.

## 0. Summary for this project
QLCoder is a harness around agent **CLIs**, not around model APIs:
- Claude Code by default (`claude -p`);
- Codex CLI (`codex exec`);
- Gemini CLI.

The agent gets MCP tools for a CodeQL language server and a Chroma RAG store.
The orchestrator compiles and runs each candidate query on the vulnerable and
fixed databases and feeds back the evaluation. Several properties of upstream
**must not carry into our experiments as they are**. §10 lists what our
adapter must do about them.

### Hazards
| Sev | Issue | Evidence | Our mitigation |
|---|---|---|---|
| blocker | Target labels written into the agent's cwd: the run log (✔ `qse:278-279` logs "Expected fixed files/methods") and every `_eval.json` (✔ `evaluation.py:549-550` stores `fixed_files` and `fixed_methods`), next to the fixed-DB SARIF. The Claude agent's Read/Glob/Grep can read them. | as cited | Evaluator artifacts and logs live outside the agent sandbox. Only the `.ql` file leaves the sandbox. |
| blocker | Feedback reveals the target methods (coverage x/y, hit/missed target keys taken from fix_info) and acts as a fixed-DB oracle | ✔ `qse:677-737`; `ql_agent.py:599-687` | Treat this as QLCoder's *allowed support for the reference pair*. Make the feedback level explicit and versioned, keep it identical across conditions, and never extend it to hidden variants. |
| blocker | No filesystem or shell sandbox: Codex runs with `--dangerously-bypass-approvals-and-sandbox` (✔), Gemini with `--approval-mode yolo`, and Claude's Read is not path-restricted [I] | `agent_backends/codex_backend.py`; `gemini_backend.py:108-113` | Planned as a bubblewrap sandbox; **implemented instead with CLI-native confinement** (Claude `--restricted`; a Codex filesystem profile) plus Landlock-confined MCP servers (D-021, D-024) |
| blocker | The whole parent environment is passed to agent CLIs (✔ `ql_agent.py:319` `os.environ.copy()`), plus `FIXED_CODEQL_DB` and `VULN_CODEQL_DB` (✔ 322-325) | as cited | Environment allowlist; no API keys; no DB paths beyond the allowed support |
| blocker | One shared, writable Chroma store that is never cleaned. Per-run `cve_analysis_*` collections persist, and `cve_ast_cache` holds *other CVEs'* fix-diff ASTs. Codex and Gemini get every chroma-mcp tool, including add and delete. | `ast_extraction.py:237-255`; `utils.py:125-144`; `codex_backend.py` config writer | A read-only, hashed corpus snapshot per run, holding only the current CVE's NVD and AST entries |
| blocker | Unbounded work: a Claude timeout does not kill the child process (✔ `claude_backend.py` `wait_for(..., 3600)` with no kill). Codex has no time or turn limit. | as cited | Process-group kill; wall-clock, turn and token caps (D-003) |
| blocker (host) | The Codex backend rewrites `$HOME/.codex/config.toml` (✔) and runs `codex login --with-api-key` before **every** prompt when `OPENAI_API_KEY` is set (✔) | `codex_backend.py` | Never run it unmodified (AGENTS.md rule 4). Per-run `CODEX_HOME`. |
| major | False success when the fixed-DB run fails. Failed SARIF generation writes an empty SARIF (✔ `qse:191-198`), or the fixed run is not evaluated (✔ `qse:641-663`). The fixed-recall flag then defaults to False, and the iteration can pass the acceptance rule. | `ql_agent.py:502,530-542` | Both runs must succeed with valid SARIF. Otherwise the iteration is an error, not a success. |
| major | A nonzero CLI exit skips evaluation of a query the agent already wrote | `ql_agent.py:344,378-380` | Always evaluate the declared query file. Log the exit status separately. |
| major | Unequal budgets across backends. Claude: 3600 s and 50 turns. Gemini: 300 s, 50 turns, and 2 calls in iteration 1. Codex: no limits, reasoning fixed at "medium". | `claude_backend.py`; `gemini_backend.py:121-261`; `codex_backend.py:365` | Uniform harness-unit limits (D-003) |
| major | Phase 2 output depends on run order. A CVE already in the AST cache gets summary-only text (even with `--no-cache-phase-output`). | `ast_extraction.py:367-408` | Precompute and freeze Phase 2 output per CVE, identical for every condition |
| major | Global `pkill -f` on `chroma-mcp`, the LSP-MCP path, and `codeql.*language-server` (✔ `ql_agent.py:87-108`) kills any matching process the user owns, including concurrent runs and IDE servers | as cited | Kill only the run's own process group or PID namespace |
| major | Unpinned toolchain: Docker installs the latest CLIs, an unpinned chromadb, `chromadb/chroma:latest`, and `uvx chroma-mcp`; codeql-lsp-mcp is at HEAD; the corpus is fetched live from the web | `Dockerfile:16-33`; `docker-compose.yml:3`; fetch scripts | Pins in PROVENANCE.json and uv.lock; frozen, hashed corpus snapshot |
| major | Self-reported cost is brittle. The Claude parser is a key-order-sensitive regex over a client-side estimate. The Codex parser reads the pre-0.4x `token_count` frames, so current Codex yields 0 tokens and cost is hard-coded 0. Failures record zeros. | `claude_backend.py:66-90`; `codex_backend.py:96-131`; `ql_agent.py:870-874` | Our own parsers for current schemas; missing usage is "unresolved", never zero (D-012) |
| major | RAG is silently missing if `CHROMA_HOST` is unset in Claude/Gemini: the `TypeError` is caught and only logged | `claude_backend.py:305-330` | Check the declared tool list against the CLI's init event (D-013) |
| minor | Method matching is by name only, so overloads merge (68 keys). The structure cache is keyed on `"vul" in path`. 25 CVEs can never succeed (22 have no evaluable target method, 3 are missing from fix_info; 8 of them appear in QLCoder.csv). | `evaluation.py:100-173`; data | Freeze structure tables per DB hash; exclude or flag those CVEs |
| minor | `query-examples-java/` holds QLCoder's solutions for 4 benchmark CVEs (2025-53622, 2025-32959, 2025-27526, 2013-7285), all Success in QLCoder.csv. They are public, so they may also be in the models' training data. | repo tree | Exclude these CVEs from evaluation; they are never in an agent sandbox |
| minor | The prompt is passed in argv (Codex), and the ARG_MAX limit is likely [I] | `codex_backend.py` | Pass the prompt on stdin |

## 1. Commit, local changes, installation
- Vendored byte-for-byte. A test enforces the digest (`tests/test_stage0_environment.py`).
- Native install uses a conda env: Python 3.11.11; chromadb 1.0.15; chroma-mcp 0.2.5; mcp 1.8.1; pandas 2.3.1; plus `asyncio==3.4.3`, `openai==1.95.1` and `mcp`, which **no upstream module imports**. We omit asyncio and openai (D-007).
- The Docker install pins nothing, as listed above.
- Paper environment (README): CodeQL 2.22.2, Claude Code 1.0.120, Gemini CLI 0.6.0, Codex CLI 0.38.0.
- Installed here: Claude Code 2.1.322 and Codex 0.167.0. Upstream warns that newer CLIs may need backend updates; §8 confirms this for Codex.
- Imports are inconsistent:
  - Only `python src/ql_agent.py` works.
  - The Claude backend imports `from src.config` and the Codex/Gemini backends import `from config`. The result is two separate config module instances.
- Hardcoded defaults: `/path/to/codeql` and `/path/to/codeql-lsp-mcp` (`config.py:23,33`).

## 2. Agent backend interface
- `AgentBackend` (`agent_backends/__init__.py`) defines:
  - `execute_prompt(prompt, env, cwd, phase)` → stdout, stderr, returncode, api_usage;
  - `setup_workspace`, `get_tool_prefix`, `parse_usage`, `create_refinement_prompt`, `get_phase3_prompts`.
- Factory: `create_backend(agent_type, model, logger, ablation_mode)`.
- The base `cleanup()` is never called. The cleanup that actually runs is `ql_agent.py:81-116`, in a `finally` block.
- **Claude:**
  - Runs `claude --print --output-format json --model <id> --max-turns 50 --verbose --allowedTools ... --disallowedTools ...` with the prompt on stdin and a 3600 s `wait_for`.
  - Registers MCP servers with `claude mcp add --scope project`, which writes `.mcp.json` into the cwd.
  - Model aliases: sonnet-4 = `claude-sonnet-4-20250514`; sonnet-4.5 = `claude-sonnet-4-5-20250929`.
- **Codex:**
  - Runs `codex exec --dangerously-bypass-approvals-and-sandbox --json -m <model> <prompt>` in its own process group.
  - Exits early once `QUERY_FILE_PATH:` is seen, but only in the old `msg` event format.
- **Gemini:** prompt piped through `sh -c`, `--approval-mode yolo`, a 300 s timeout.

## 3. Synthesis phases and stopping rule
- **Agent cwd:** `output/ql_agent_<CVE>_<ts>_<N>-iterations_<model>_<ablation>/results`, inside the repository.
- **Phase 1 (agent):**
  - Gets the full diff and the CVE ID.
  - In full mode it queries `nist_cve_cache`, `cwe_data` and the `codeql_*` collections.
  - no_tools and Claude no_docs instead get the NVD description from `data/cve_descriptions.json`.
  - Output is saved to the run's `cve_analysis_*` collection.
- **Phase 2 (no LLM):**
  - Groups changed lines by file basename, and runs a generated AST query on both DBs.
  - Writes AST-node CSVs, differences, and `cve_ast_cache`.
  - Skipped in no_tools and no_ast.
- **Phase 3 (agent, iterations 1..N):**
  - Iteration 1: CVE ID, absolute query path, collection names and filters, and a query skeleton. No diff and no DB paths.
  - Later iterations: feedback (below) plus the same pointers.
  - Iteration success (✔ `ql_agent.py:524-553`) = compiled ∧ `vuln_tp_results_method > 0` ∧ ¬`fixed_recall_method`. `vuln_tp_results_method` counts SARIF **results** hitting a target method (✔ `evaluation.py:533`), not methods.
  - Stops at the first success. Otherwise it stops at `--max-iteration`: default 5, but the paper CSVs reach 10, and 20 to 50 for gpt-oss.
  - With no success, it returns `success: false` and no final query. There is no best-iteration selection.
- **Feedback** (`ql_agent.py:555-711`, `qse:576-737`) contains:
  - the previous query and compile errors;
  - result counts for both DBs, method recall for both, and TP counts;
  - "Coverage x/y target methods";
  - missed, hit and fixed-hit target method keys (`path:Class:method`, from fix_info) and up to 3 target file basenames;
  - verdict text: EXCELLENT, PARTIAL, or MISS.

  Alert locations outside target methods are not listed.

## 4. Reference-pair evaluation
- **Targets:** the fix_info rows for the CVE. Kept: non-test `.java` files and `file:class:method` keys with a non-empty class and method. `method_start`, `method_end`, `signature` and `commit` are never read.
- **Hits:** each codeFlow step (or the result location when there are no codeFlows) is mapped to its innermost class and method using per-DB structure tables from `src/queries/fetch_*_locs.ql`. Matching is by name, allowing path suffix variants.
- **Multiple fix commits:**
  - The diff and the fixed DB use the *latest* fix commit by committer time (`get_cve_repos.py:203-217`).
  - Targets are the union over all fix commits.
  - 20 CVEs have more than one fix commit.
- **The diff is `git diff <buggy> <latest fix>` over the whole tree, tests included.**
  - For CVE-2018-1002200 (✔, our own check), buggy→fix touches 8 main-source files (+390/−6).
  - The security change in the merged PR is 9 lines in `AbstractUnArchiver.extractFile`.
  - Incidental differences are therefore part of the reference pair.
- **Results CSV:**
  - In the 14 QLCoder, ablation and cross-model CSVs, `Success` ≡ the iteration rule, with 0 mismatches (delegated check).
  - `CodeQL.csv` uses a different rule.
  - The script that produced the CSVs is not in the repository.

## 5. Retrieval corpus and contamination
| Collection | Source | Notes |
|---|---|---|
| `codeql_java_stdlib` | crawl of codeql.github.com standard-library docs | live web, unversioned |
| `codeql_ql_reference` | QL language reference crawl | live web |
| `codeql_language_guides` | 6 fixed Java guide URLs | live web |
| `codeql_local_queries` | every `.ql`/`.qll` under the configured java-all and java-queries paths | **includes the standard CWE-22 queries**; legitimate, but it shapes the S/Q comparison |
| `cwe_data` | `cwec_latest.xml.zip` from MITRE | "latest", unversioned; no Observed_Examples |
| `nist_cve_cache` | NVD API 2.0, one record per `cves/CVE-*` directory | wiped and refetched on each run of the fetcher |
| `cve_ast_cache` | Phase 2 AST of each CVE's fix diff | **cross-task: other CVEs' fix ASTs** |
| `cve_analysis_<cve>_<pid>_<ts>` | Phase 1/2 outputs of each run | never deleted; the deletion script is broken (`get_chroma_client` without `()`) |

- **Embedding:** no embedding function is set anywhere, so Chroma's default applies [I: all-MiniLM-L6-v2 ONNX, downloaded on first use]. It must be pinned and cached.
- **Generated queries:** never stored in Chroma. `query-examples-java/` is not indexed.

## 6. Workspace visibility
- **What the prompts give:** the diff (Phase 1), the query path, and collection names.
- **Also reachable:**
  - the DB paths, through the environment;
  - the label files in the cwd (see Hazards).
- **Through the Codex and Gemini shells:**
  - `data/fix_info.csv`;
  - the fixed DB;
  - full git history including the fix commit (`cves/<CVE>/<repo>`);
  - `query-examples-java/`;
  - other runs' output directories.
- **Path restrictions:** `QUERY_FILE_PATH` accepts any existing path. Only some Claude prompts say "DO NOT LEAVE THIS DIRECTORY", and prompts are not access control.

## 7. CodeQL usage
- **DB creation:** `codeql database create <db> --source-root <repo> --language java --build-mode=none --overwrite`, with a 600 s timeout and no thread or RAM flags (`scripts/build_codeql_dbs.py:135-149`).
- **Evaluation:** `query compile`, `query run`, `bqrs decode --format=csv`, `database analyze --format=sarif-latest --rerun`, `database cleanup --cache-cleanup=clear`.
  - The vulnerable and fixed DBs run **in parallel**.
  - No timeout, no `--threads` or `--ram`.
  - The DBs are mutated (cache cleanup).
- **`qlpack.yml`:** `codeql/java-all: "*"`, no lockfile, and no `pack install`, so it relies on the bundled packs [I]. Our bundle provides java-all 7.4.0, matching the defaults in `config.py`.
- **Binary paths:** `CODEQL_PATH` is used by `qse`, while other modules call a bare `codeql` from PATH.
- **Buildless extraction and dependencies (our own run, ✔):** CodeQL 2.22.2's Java extractor in `build-mode=none` uses the **system Maven (3.8.7)** and a bundled depgraph plugin to resolve dependencies, downloading POMs from Maven Central while the DB is built. Upstream's Docker image has no Maven, so its DBs may resolve fewer external types than ours.
  - Implications: DB content depends on network and Maven state, and Maven reads project POMs (handoff §8: untrusted build scripts).
  - Our policy (current, D-021): build DBs on the host with Maven's repository pinned under `$LWT_DATA_ROOT`; record the resolution outcome (ok, partial or failed, with failed artifacts) in each database's metadata, refuse failed resolution, and flag partial resolution in subject manifests (review S1-010). The earlier plan to build in a sandbox with Maven-Central-only egress (D-018) was dropped with the sandbox.

## 8. Usage and cost accounting
- **Claude:** one regex requiring `"total_cost_usd":X,"usage":{"input_tokens"…"output_tokens"` in a fixed key order. The CLI's client-side cost estimate is summed verbatim.
- **Codex:** sums `msg.token_count` frames. Current Codex `exec --json` reports usage only in `turn.completed.usage` (input, cached_input, cache_write_input, output, reasoning_output; ✔ our smoke test), so upstream's parser reads 0. Cost is always 0.
- **Gemini:** reads `stats.models.*.tokens`; no cost.
- **On parse failure:** usage is zeros labelled `character_estimate_fallback`, although nothing is estimated.
- **Inconsistent aggregates:** `token_usage_summary.txt` and `iterative_metadata.json` differ, and the latter double-counts Gemini iteration 1.
- **Other gaps:** timeouts record zero usage, and nothing is written if setup fails.

## 9. Licences and redistribution
- QLCoder: MIT (Copyright 2026 Claire Wang). It is vendored with its LICENSE.
- codeql-lsp-mcp: MIT. It is not vendored; only our lockfile is committed.
- CodeQL CLI and bundle: GitHub CodeQL Terms and Conditions, not open source. We download it and never redistribute it. Use: analysis of open-source projects for research.
- Not yet verified:
  - the licence of upstream's `data/*.csv` (derived from CWE-Bench-Java);
  - MITRE CWE terms;
  - NVD terms.

  These are to check before the public artifact (Stage 7).

## 10. Requirements for our adapter (Stages 1–2)
1. **Per-run confinement.** *(As planned at Stage 0; superseded. The implemented mechanism is in D-021 and D-024: Claude `--restricted`; a Codex profile denying the operator's home, all shared project state and /tmp; Landlock for MCP servers.)* Originally: bubblewrap with explicit mounts:
   - workspace (rw);
   - vulnerable and fixed DBs (ro, per run copies when analysis mutates them);
   - pinned tools (ro);
   - the corpus snapshot (ro).

   No `$HOME`, repository, `private_evaluation`, other runs, or secrets beyond the CLI credential. Environment allowlist. Process-group or PID-namespace cleanup.
2. **Clean, identical harness (D-013).** A fresh CLI config per run, with plugins, skills, hooks, memory and instruction files disabled, and the init event checked against an allowlist.
3. **Evaluation outside the sandbox.** The orchestrator copies out only the declared `.ql`. Logs, SARIF and `_eval.json` never enter the agent's view.
4. **Corrected acceptance.** Both DB runs and valid SARIF are required. Errors are errors, never successes (handoff §14). The declared query is evaluated whatever the CLI's exit status.
5. **Explicit feedback level.** QLCoder's reference-pair feedback (target coverage) is the "allowed support" of the baseline. It is versioned, identical across conditions, and never applied to hidden variants.
6. **Frozen Phase 2 and corpus.**
   - Phase 2 AST output is precomputed per CVE.
   - The docs, CWE and local-query corpus is built once and hashed.
   - Each run gets only its own CVE's NVD and AST entries.
   - The embedding model is pinned.
7. **Uniform limits (D-003)** and our own usage parsers. Missing usage is "unresolved".
8. **Subject screening.**
   - Exclude the 4 CVEs with public QLCoder example solutions and the 25 CVEs that can never succeed.
   - Flag CVEs whose targets are test-only or whose diffs are dominated by generated or incidental changes.
