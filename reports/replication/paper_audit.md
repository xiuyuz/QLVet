<!-- Written by the paper-audit workflow (9 agents, claims re-checked by a skeptic), 2026-11-12 18:38; terms renamed to plain names. -->
# QLCoder replication: status, gaps and options (draft)

Draft for the operators, 2026-11-12. Run records are as of 18:29 SGT. The D-040 replication batch is still running, so its counts will change. This draft covers the paper, the baselines run so far, and the options for further replication. It does not cover the status of our own methods (refinement and executable memory).

**Terms.** "Standard CodeQL" is the standard TaintedPath and ZipSlip queries (CodeQL 2.22.2), scored with QLCoder's method-level rule (`scripts/condition_s.py`). "Adapted QLCoder" is upstream QLCoder run through our adapter and CLI harness. **†** marks items read for this draft after the verification pass; the appendix says how each was read.

## 1. Short answer

- **We have checked the paper.** We read arXiv 2511.08462 v1–v5 (v5, 26 Aug 2026, is the ICLR 2026 version).
  - The released per-CVE CSVs reproduce exactly the headline 94/176 = 53.4%, Tables 1–4, the CodeQL and IRIS rows of Table 2, and every Gemini and Codex cell of Table 5.
  - `QLCoder.csv` applies upstream's method-level success rule on all 176 rows.
  - Two things do not fit: Table 5's Claude Code row does not reproduce, and 61 of the 82 failures report fewer than 10 iterations.
- **Baselines run so far.**
  - Standard CodeQL on all 10 prepared subjects (`reports/condition_s.csv`).
  - Adapted QLCoder in 17 valid runs, all accepted: 11 developmental runs on our 5 non-holdout subjects, plus 6 runs of the D-040 replication batch since 18:07 †.
  - Not run: IRIS, the paper's ablation of Claude Code without QLCoder's tools, Gemini and GPT-5.
- **We cannot claim a reproduction.**
  - The paper's model (`claude-sonnet-4-20250514` in upstream's code) and GPT-5 are not served on our subscriptions (D-038).
  - Our CLIs, language server, retrieval corpus, confinement and acceptance check also differ (§4).
  - The claim we can make is "QLCoder, adapted and budgeted" (D-004).
  - D-040 tests that the adaptation does not weaken QLCoder: Sonnet 4.5 must succeed on at least 20 of 40 CWE-22 CVEs, where the paper had 26. So far 6 of its 120 runs are recorded †.
- **Per CVE, our adapted QLCoder has so far been at least as strong as the paper's.**
  - Sonnet 5.5 accepted all 5 non-holdout CVEs, at earlier iterations than the paper's runs.
  - It used 2–27% of the paper's tokens per CVE †.
  - It accepted CVE-2022-4244, which the paper's QLCoder failed.
  - These are single runs.
- **Biggest open discrepancy: standard CodeQL on mpxj (CVE-2020-35460) and goomph (CVE-2022-26049).**
  - We accept the standard queries on both. The paper's `CodeQL.csv` marks them Success FALSE and lists 22 and 53 alerts where we find 1 and 2.
  - The paper defines no success rule for CodeQL and released no fixed-version CodeQL data, so running CodeQL cannot settle the verdict gap.
  - Running CodeQL can test the alert-count gap (§5). The gap runs both ways: on myfaces (CVE-2011-4367) we find 26 alerts and the paper 6 †.

## 2. What the paper reports and how it scores

**Setup (v5)**
- **CVEs:** 176 CVEs in 111 Java projects (§1). These are the ones that built: "111 (out of 120) Java CVEs evaluated in IRIS ... and 65 (out of 91) 2025 CVEs" (§4.1). 48 of them are CWE-22 (Table 1).
- **Model:** "use Claude Sonnet 4 for all our experiments" (§4.1), inside Claude Code. Upstream's README gives the paper environment as Claude Code 1.0.120 and CodeQL 2.22.2 (`upstream/qlcoder/README.md:319-327`).
- **Iterations and turns:** "we use a maximum of 10 iterations (N=10)" (§4.1). "we set M=50, i.e., the agent may interact with tools up to 50 times before generating a candidate query for validation" (§3.2).
- **Calls per CVE:** one analysis call plus up to 10 query-writing calls (App. A).
- **Not stated:** any time, token or USD cap, and the number of runs per CVE. Table 7 has one row per CVE.
- **Inputs:**
  - the fix diff, "manually filtered ... to be only related to the given CVE" (§3.3);
  - language-server (LSP) tools;
  - retrieval over CodeQL documentation and queries, plus cached NVD and CWE entries;
  - AST snippets;
  - "no free web search" (App. B.1).

**Success rule**
- **Formal definition (§3.1).**
  - "Q generates at least one path π in the vulnerable version that traverses the patched region".
  - "no path reported on the fixed version should traverse the patched locations".
  - "these criteria may admit potentially false positive paths in both versions".
- **As applied (App. D.3).** "> 0 true positive method hits on the vulnerable CodeQL database ... and no false positive method hits on the fixed version's CodeQL database".
- **In upstream's code.**
  - Success needs three things: the query compiled; an alert path in the vulnerable version passes through a fix method; no fixed-version path does (`upstream/qlcoder/src/ql_agent.py:530-539`).
  - Fix methods come from `data/fix_info.csv` and are matched by file, class and method name.
  - `QLCoder.csv` follows this rule on 176 of 176 rows. 19 of its 94 successes still raise alerts on the fixed version.
- **Feedback.** From iteration 2, "the feedback also includes any successful method hits, false positive method hits, and which fixed methods have not been detected by the query" (App. D.2). QLCoder and the Claude-Code-only baseline get this feedback; CodeQL and IRIS do not.
- **Unwinnable CVEs.** With the released labels, 8 of the 176 CVEs have no matchable fix method and cannot succeed.

**Results**
- 94/176 = 53.4% succeed and 175/176 compile.
- CWE-22: 31/48 = 64.6%. Pre-2025: 57.7%. 2025: 46.2% (Tables 1 and 3).
- The F1 of 0.7 is measured on the 130 CVEs shared with the baselines; over all 176 it is 0.658.
- Cost: "the average time to synthesize each query took 3712 seconds. The average cost for each synthesized query was 2.90 USD" (§4.6). Table 7 averages 4.6M tokens per CVE, cache tokens included.

**Baselines**
- **CodeQL.**
  - The paper describes it as "CodeQL (version 2.22.2) query suites" (§4.1), taken "from CodeQL's security QL pack. We picked the CVEs that have CWEs supported by CodeQL's security queries" (App. A).
  - It is scored on the vulnerable version only: recall 20.0%, precision 0.055, F1 0.073 on 130 CVEs (Table 2). The paper reports no CodeQL success rate.
  - `CodeQL.csv` has a Success column that the paper does not define: 1 TRUE in 131 rows, and FALSE on all 48 CWE-22 rows †. It has no fixed-version columns.
  - Four of its queries exist only under `experimental/`, although `results.md:19` calls the set "default CodeQL queries".
- **IRIS.** Recall 35.4%, precision 0.031, F1 0.048 (Table 2). Its 2025 rows are doubtful: their CWE labels differ from `QLCoder.csv` for 17 of 24, and six pairs of rows from different projects have identical counts.
- **Claude Code without QLCoder's tools.** 2/20 = 10% on the 20-CVE ablation list, where QLCoder scored 10/20 (Table 4). The abstract sets this 10% against the 53.4% over all 176.
- **Other agents (Table 5, 20 CVEs from 2025).** For example, GPT-5 medium with QLCoder: 20% success; Gemini 2.5 Pro: 0%.

## 3. Our 10 subjects

How to read the table:
- **a/b:** alerts that touch a fix method, out of all alerts. For the paper this is `vuln_tp_results_method` / `vuln_num_results`. For our standard CodeQL, the vulnerable version is shown first, then the fixed version.
- **@k:** accepted at iteration k. Every adapted-QLCoder run listed was accepted.
- **W:** the run got the whole buggy-to-fix diff. These runs came before D-041 and are outside the protocol.
- **C:** the run got the CVE diff (D-041). These are D-040 protocol runs.

| CVE (project) | Proposed split | Paper CodeQL | Our standard CodeQL | Paper QLCoder | Our adapted QLCoder (valid runs) |
|---|---|---|---|---|---|
| CVE-2018-1002200 (plexus-archiver) | development | 0/0, FALSE | 0/0 → 0/0, no | TRUE @3 | W: Sonnet 5.5 @2, Haiku 5.5 @1, gpt-6-luna @4, gpt-6.1-sol @1. C: Sonnet 4.5 @2; gpt-6.1-sol running |
| CVE-2018-1002202 (zip4j) | development | 0/6, FALSE | 0/0 → 0/0, no | TRUE @3 | W: Sonnet 5.5 @2, Haiku 5.5 @2, gpt-6-luna @2, gpt-6.1-sol @2. C: Sonnet 4.5 @1, gpt-6.1-sol @3 |
| CVE-2018-1002201 (zt-zip) | library source | 2/5, FALSE | 2/5 → 2/5, no | TRUE @10 | W: Sonnet 5.5 @3. C: Sonnet 4.5 running |
| CVE-2022-4244 (plexus-utils) | library source | 1/8, FALSE | 1/1 → 1/1, no | FALSE (Iteration Count 3) | W: Sonnet 5.5 @1. C: gpt-6.1-sol @2 |
| CVE-2023-37460 (plexus-archiver) | library source | 0/0, FALSE | 0/0 → 0/0, no | TRUE @6 | W: Sonnet 5.5 @2. C: gpt-6.1-sol @3; Sonnet 4.5 running |
| CVE-2020-35460 (mpxj) | course holdout | 1/22, FALSE | 1/1 → 0/0, **yes** | TRUE @8 | none (held back) |
| CVE-2022-26049 (goomph) | course holdout | 1/53, FALSE | 1/2 → 0/1, **yes** | TRUE @2 | none (held back) |
| CVE-2025-0851 (djl) | course holdout | 2/2 (ZipSlip only), FALSE | 2/4 → 1/3, no | TRUE @9 | none (held back) |
| CVE-2022-22932 (karaf) | course holdout | not in paper | 3/19 → 3/19, no | not in paper | none |
| CVE-2022-4065 (testng) | holdout alternate | not in paper | 1/1 → 0/0, **yes** | not in paper | none |

**Sources**
- Paper CodeQL: `upstream/qlcoder/iclr-2026-results/CodeQL.csv` lines 6–8, 20, 29, 37, 40, 46.
- Our standard CodeQL: `reports/condition_s.csv:2-11`.
- Paper QLCoder: `QLCoder.csv` lines 8–10, 22, 31, 39, 42, 48.
- Our adapted QLCoder: `reports/calibration/qlcoder_runs.jsonl` and `summary.md:14-25`, `reports/replication/pre_protocol_runs.jsonl:1-3`, `reports/replication/qlcoder_runs.jsonl:1-6` †.
- Split: `docs/PILOT_PROPOSAL.md:92-98`. This is a proposal; the ★ decision is still open.
- D-040 runs not started on these five CVEs at 18:29 †: Sonnet 5.5 on all five, Sonnet 4.5 on CVE-2022-4244, and gpt-6.1-sol on CVE-2018-1002201.

**Notes**
- **The three Sonnet 5.5 runs listed as in progress have finished.** The brief for this draft described the Sonnet 5.5 runs on 4244, 1002201 and 37460 as in progress. They finished by 17:27, 17:33 and 17:55, accepted at iterations 1, 3 and 2. They were then set apart as pre-protocol runs because they got the whole diff (`reports/replication/README.md:41-46`). "Running" in the table marks D-040 runs whose logs were still being written at 18:29 †.
- **Runs not counted:**
  - Sonnet 5.5 on 1002200 at 01:14: its fixed-version evaluation failed and was read as clean.
  - gpt-6.1-sol at 02:46 and 03:00: both used web access (`reports/calibration/README.md:25-31`).
  - The smoke run with a 1-iteration budget. `summary.md:27` counts it in Haiku 5.5's "3/3".
  - The pre-protocol gpt-6.1-sol run that failed in a database collision (`pre_protocol_runs.jsonl:4`).
  - Nine run folders started 18:00–18:04 that have no summary and no record row †.
- **Four calibration acceptances predate D-031's both-evaluations check:** Haiku 5.5 and Sonnet 5.5 on 1002202, and gpt-6-luna on both CVEs. CodeQL 2.22.2 wrote the fixed-version SARIF of each accepted iteration, with 0–16 results. So none of them is upstream's empty placeholder †.
- **The paper's QLCoder failure on 4244 is logged at iteration 3.** A failure should run all 10 iterations; 61 of the 82 failures in `QLCoder.csv` show the same pattern. Single runs on both sides mean no per-CVE difference can be attributed to a cause.

## 4. How our adapted QLCoder deviates from the published setup

| Aspect | Published | Ours (adapted QLCoder) | Effect |
|---|---|---|---|
| Model | Claude Sonnet 4 for all experiments (§4.1); upstream default `claude-sonnet-4-20250514` | Sonnet 5.5 (main), Sonnet 4.5 (fidelity check, D-040), gpt-6.1-sol; calibration also used Haiku 5.5 and gpt-6-luna. Sonnet 4 and GPT-5 are not served (D-038) | High: success, iterations and cost depend on the model |
| Training exposure | Sonnet 4 cut-off March 2025 (§4.3); the 2025 CVEs were reported January–August 2025 (§7) | Sonnet 4.5 is a 2025-09-29 snapshot (from its ID), before the paper's v1 (11 Nov 2025). Cut-offs of Sonnet 5.5, gpt-6.1-sol, Haiku 5.5 and gpt-6-luna are not recorded. The public results repo (2026-08-28) holds QLCoder's queries for 4 benchmark CVEs, one of which is in D-040 † | Medium: the pre/post cut-off split does not carry over |
| Coding CLI | Claude Code 1.0.120, Codex 0.38.0 (`upstream/qlcoder/README.md:319-327`) | Claude Code 2.1.322, Codex 0.167.0, pinned (`configs/harness.lock.json`); the Task tools replace `TodoWrite` (D-026) | Medium: system prompt, tools and turn accounting differ |
| Fix diff given to the agent | "manually filtered ... to be only related to the given CVE" (§3.3); upstream's script writes the whole buggy-to-fix diff | Whole diff for calibration and the pre-protocol runs; since D-041, `fix.cve.diff`, limited to the Java files the fix commits change | Medium: whole diffs have a median of about 2,000 lines on our 45 subjects, up to 597,776 (D-041) |
| Language server | The authors' LSP-MCP server, version not public; 7 tools (App. C) | `codeql-lsp-mcp` a33ea82 with a 10-line diagnostics-race patch (D-023); 9 tools | Medium: the paper's no-LSP ablation lost 25 points |
| Retrieval corpus | Live shared Chroma store; "same-version CodeQL API documentation" (§3.3) | Frozen `corpus-20261111`: CWE 4.18, docs fetched 2026-11-11, standard-library reference newer than `java-all` 7.4.0. Each run's copy holds only its own NVD record (D-025) | Medium: the paper's ablation without docs and references lost 30 points |
| Confinement | Released code: the agent works next to upstream's evaluator logs, with the full environment; Codex runs unsandboxed, with no turn or time limit | Workspace outside the repo; Claude `--restricted`; Codex sandbox and permission profile; minimal environment (D-021, D-024) | Medium for Claude, where the adapted QLCoder can only be harder; high for Codex: the paper's Codex rows are not comparable |
| Web | "no free web search" (App. B.1) | None (D-032); two earlier gpt-6.1-sol runs that used the web are excluded | Low |
| Budgets | N=10, M=50; no time or token cap stated | N=10, M=50; 1 h per window; 50 tool calls per Codex window; 4 h and 10M tokens per run (frozen, D-042) | Low: no paper run exceeded our run caps (Table 7 maximum: 7,894 s, 8.73M tokens) |
| Acceptance | Method-level rule; a failed fixed-version evaluation reads as clean | Same rule, and both evaluations must have run (D-031) | Low: the adapted QLCoder is stricter; one false acceptance was excluded |
| Window exit | A window's query is evaluated only if the CLI exited with code 0 | Always evaluated | Low: favours the adapted QLCoder only after abnormal exits, and none have happened so far |
| CodeQL and databases | 2.22.2; build mode not stated (released code builds without compiling) | Same bundle and packs; buildless, with Maven/Gradle dependency resolution; explicit threads and RAM; 12 slots (D-039) | Low to medium: extracted types differ where dependencies resolve |
| Repetitions | Not stated; one row per CVE | One run per CVE and model (D-040) | Medium: single runs on both sides, so per-CVE differences are weak evidence |
| Cost accounting | Sum of Claude Code's `total_cost_usd`; tokens per response, cache included | Subscription logins; the ledger sums the same four token fields; no USD figure | Cost and time are not comparable |
| Subjects | 176 CVEs, all CWEs | 10 prepared CWE-22 subjects, 2 of them not in the paper; D-040 uses 40 of the 48 CWE-22 CVEs | High for aggregate claims |

**What we can claim**
- The adapted QLCoder runs upstream QLCoder's orchestrator, prompts, Phase 2, evaluator and feedback from a per-run copy of the pinned commit b879ac2.
- It overrides only these parts (`src/lwt/qlcoder_adapter.py:205-326`):
  - CLI execution and workspace setup;
  - usage parsing and process-group cleanup;
  - a guard against stand-in SARIF files;
  - the check that both evaluations ran;
  - the Chroma host;
  - output paths rewritten in the prompts.
- It keeps the paper's N=10 and M=50, CodeQL 2.22.2 and no web access, and runs only the "full" ablation mode.
- This supports D-004's labels "QLCoder–Claude Code, adapted and budgeted" and "QLCoder–Codex, adapted and budgeted". D-004 also says: "We do not claim to reproduce the paper's numbers." So we make no claim about 53.4%, 64.6% on CWE-22, Table 7's costs or Table 5's rates.
- If D-040 passes, we can add one claim: with the closest served model, the adapted pipeline succeeds on the paper's CWE-22 set within the protocol's margin of the paper's 26/40.

## 5. The standard-CodeQL discrepancy

**What differs** (the 8 CVEs that appear in both `CodeQL.csv` and `condition_s.csv`)
- **Fix-method hits agree.** On the vulnerable version they are identical (0, 2, 0, 1, 1, 1, 0, 2), so vulnerable-side method recall agrees on 8 of 8. Fix-file hits agree on 7 of 8; on zip4j the paper has 2 and we have 0.
- **Alert totals differ on 5:** mpxj 22 vs 1, goomph 53 vs 2, plexus-utils 8 vs 1, zip4j 6 vs 0, djl 2 vs 4. All of the paper's extra alerts lie outside the fix methods.
- **So precision and F1 differ.** These are Table 2's metrics. They differ on 4 of the 8 CVEs, or on 3 if djl is scored with ZipSlip alone, as the paper did.
- **djl is explained.** The paper ran ZipSlip alone (its Query ID is `ZipSlip`), and our ZipSlip output equals its row, paths included. Our 2 extra alerts are java/path-injection from a remote source (`conn.getInputStream()`, `Utils.java:519`), outside the fix methods.
- **The verdict differs on mpxj and goomph:** the paper has Success FALSE, and we accept. The "0 of 48" in `reports/STATUS.md:104` refers to this undefined CSV column; the paper itself makes no such statement.
- **The gap runs both ways on the newly prepared subjects.** At 18:31, 14 prepared subjects have a `CodeQL.csv` row. Our vulnerable-version totals equal the paper's on 7, are lower on 6, and are higher on 1 (myfaces CVE-2011-4367: ours 26, paper 6) †.

**Why the verdicts differ: hypotheses, most likely first**

1. **Success was never computed against the fixed version for the 107 pre-2025 rows** (the rows whose Query IDs read "CWE-NN").
   - For:
     - all 107 rows are FALSE, including 23 with vulnerable-version recall, and CVE-2020-5410, which has precision 1.0;
     - the CSV has no fixed-version columns;
     - `IRIS.csv` has no Success column at all;
     - the paper reports no CodeQL success rate.
   - Against: the 2025 rows have a working column (CVE-2025-53621 is TRUE).
   - Test: none with CodeQL. It needs the authors' baseline script or their fixed-version data, neither of which is in upstream (`reports/upstream_audit.md:115`).
2. **A stricter rule: no alert at all on the fixed version.**
   - For: with our own alerts, this rule turns goomph FALSE, because the launcher alert at `Main.java:535` survives the fix.
   - Against: App. D.3 states the method rule. With our alerts, mpxj stays TRUE (0 fixed alerts), so this explanation needs the paper's extra mpxj alerts to survive the fix.
   - Test: T1–T3, then T6 under the three rules; T8.
3. **The paper's fixed-version alerts did reach the fix methods, through other sources.**
   - Unlikely for goomph: it is the same 3-path alert, and the fix adds a `normalize().startsWith` guard.
   - Possible for mpxj: the paper's fix-method alert has 1 path where ours has 3, so it may be a different alert.
   - Test: T1–T2 on the fixed databases, then T6 under the method rule.
4. **A quirk in upstream's evaluator.** It caches structure tables according to whether the database path contains "vul". Unlikely, because our fixed-version alerts are nowhere near the fix methods. Test: an offline check; no CodeQL needed.

**Why the alert counts differ: hypotheses, most likely first**

1. **The pre-2025 rows came from a different pipeline:** other databases (IRIS needs built ones), another CodeQL or query-pack version, or both.
   - For:
     - the differences run both ways (see above);
     - the one 2025 row we can compare, djl, matches exactly, paths included;
     - path counts differ even where totals match (zt-zip: 8 vs 17);
     - three `CodeQL.csv` rows have results but 0 paths, which upstream's current evaluator cannot produce;
     - `CodeQL.csv` and `IRIS.csv` use the same Query ID style and cover the same 130 CVEs.
   - Against: the paper states CodeQL 2.22.2 for its baselines, and the fix-method path counts for goomph (3) and plexus-utils (4) match ours.
   - Test: T-A, then T9 and T7.
2. **Extra local-input sources:** `java/path-injection-local` from a query pack older than 1.0.0, or TaintedPath with `--threat-model=local` or `all`.
   - For: where the paper is higher, the project reads local inputs, and where those reads are absent there is no excess:
     - mpxj has 15 non-test files with a `main` method;
     - goomph's launcher has 58 lines calling `getProperty`/`getenv`, and a `main`;
     - plexus-utils has 10 files calling `getProperty`/`getenv`;
     - zip4j sets `FILE_SEPARATOR = System.getProperty(...)`.
   - Against:
     - it cannot explain myfaces, where the paper is lower;
     - the 'local' threat model includes file sources, which zt-zip and plexus-archiver use without any excess;
     - local sources would probably add fix-method hits that the paper does not show.
   - Test: T0–T3, then T6.
3. **A whole query suite counted per CVE.** Largely refuted.
   - Counts differ by CWE on the same commit (DSpace eca7968b: 290 for CWE-22, 39 for CWE-79).
   - java-queries 1.6.1 has only two CWE-022 queries.
   - A CWE-filtered security-extended selection remains possible. Test: T4, T5.

**Commands**

Run these after the D-040 batch has finished. Runs link the shared cached databases, and upstream cleans and queries them in place (D-041). Run from the repo root after `source scripts/env.sh`. Each CodeQL call holds slot 0 of the 12 CodeQL slots (D-039) and passes `--threads`/`--ram` (AGENTS.md rule 2).

```sh
CQ=$LWT_DATA_ROOT/tools/codeql-2.22.2/codeql/codeql
JQ=$LWT_DATA_ROOT/tools/codeql-2.22.2/codeql/qlpacks/codeql/java-queries/1.6.1
MF=$LWT_DATA_ROOT/data/subjects/manifests
LOCK=$LWT_DATA_ROOT/cache/codeql.lock
CC=$LWT_DATA_ROOT/cache/codeql-common-caches
OUT=$LWT_DATA_ROOT/runs/_diag_s_gap; mkdir -p $OUT/home
db() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' $MF/$1.json ${2}_db; }
an() { flock $LOCK env HOME=$OUT/home nice -n 10 $CQ database analyze "$@" --format=sarif-latest --threads=4 --ram=8192 --common-caches=$CC; }
CVES=(CVE-2018-1002200 CVE-2018-1002201 CVE-2018-1002202 CVE-2020-35460 CVE-2022-26049 CVE-2022-4244 CVE-2023-37460 CVE-2011-4367 CVE-2018-1047)

# T-A (no CodeQL; can run any time as subjects get databases): our totals against CodeQL.csv
python3 -I - <<'EOF'
import csv, json, glob
paper = {}
for r in csv.DictReader(open('upstream/qlcoder/iclr-2026-results/CodeQL.csv', newline='')):
    paper.setdefault(r['CVE ID'], r)
for f in sorted(glob.glob('$LWT_DATA_ROOT/data/subjects/manifests/*.json')):
    m = json.load(open(f)); r = paper.get(m['cve'])
    if not r: continue
    tp, zs = m['s_vulnerable_TaintedPath'], m['s_vulnerable_ZipSlip']
    ours = {'ZipSlip': zs, 'TaintedPath': tp}.get(r['Query ID'], tp + zs)
    print(m['cve'], r['Query ID'], 'paper', r['vuln_num_results'], 'ours', ours)
EOF

# T0: check the option name before T1/T2
$CQ database analyze --help | grep -n -A3 -- '--threat-model'

# T3 (default; must reproduce standard CodeQL), T1 (local sources), T2 (all sources): whole CWE-022 directory, both versions
for c in "${CVES[@]}"; do for v in vulnerable fixed; do
  an "$(db $c $v)" $JQ/Security/CWE/CWE-022 --rerun --output=$OUT/$c-$v-cwe022-default.sarif
  an "$(db $c $v)" $JQ/Security/CWE/CWE-022 --threat-model=local --rerun --output=$OUT/$c-$v-cwe022-local.sarif
  an "$(db $c $v)" $JQ/Security/CWE/CWE-022 --threat-model=all --rerun --output=$OUT/$c-$v-cwe022-all.sarif
done; done

# T4: suite membership (no database)
for s in java-code-scanning java-security-extended java-security-and-quality java-security-experimental; do
  echo "== $s"; $CQ resolve queries $JQ/codeql-suites/$s.qls | grep -E 'CWE-022|CWE-073|CWE-036'; done

# T5 (optional): a whole suite on mpxj, counted per rule
an "$(db CVE-2020-35460 vulnerable)" $JQ/codeql-suites/java-security-extended.qls --rerun --output=$OUT/CVE-2020-35460-vulnerable-secext.sarif
jq -r '.runs[].results[].ruleId' $OUT/CVE-2020-35460-vulnerable-secext.sarif | sort | uniq -c

# T6 (Python only): total, fix-method and fix-file alerts per SARIF
python - $OUT <<'EOF'
import sys
from pathlib import Path
sys.path.insert(0, 'scripts')
from condition_s import fix_methods
from lwt.protocol_a import classify, target_spans
src = Path('$LWT_DATA_ROOT/data/subjects/src')
for f in sorted(Path(sys.argv[1]).glob('CVE-*-cwe022-*.sarif')):
    p = f.name.split('-'); cve, ver = '-'.join(p[:3]), p[3]
    ok = []
    for t in fix_methods(cve):
        try: target_spans(src / cve / ver, [t]); ok.append(t)
        except (ValueError, FileNotFoundError): pass
    sp = target_spans(src / cve / ver, ok)
    m = classify(f, sp); fl = classify(f, {k: [(1, 10**9)] for k in sp})
    print(f.name, 'total', m['alerts_in_target'] + m['alerts_elsewhere'], 'method', m['alerts_in_target'], 'file', fl['alerts_in_target'])
EOF
```

T8: compare against the paper's 2025 rows.
- CVE-2025-46096, CVE-2025-49656 and CVE-2025-53622 are CWE-22 rows from 2025 in the D-040 set.
- Once their databases exist, rerun standard CodeQL on all subjects: `python scripts/condition_s.py > reports/condition_s.csv` (CodeQL; planned in `reports/replication/README.md:35-36`). Then run T-A and compare per query.
- For the verdict, CVE-2025-46096 is the informative row: TaintedPath, 2 of 12 alerts in fix methods, FALSE (`CodeQL.csv:47`).
- CVE-2025-53621 (DSpace, XXE, paper TRUE) would need preparing. That needs approval, and DSpace is large.

T7 and T9 need operator approval:
- T7 needs a second CodeQL bundle; D-008 pins 2.22.2.
- T9 runs a Maven build.

```sh
# T9: a database built by compiling (autobuild); repeat for CVE-2011-4367
cp -a $LWT_DATA_ROOT/data/subjects/src/CVE-2020-35460/vulnerable $OUT/src-mpxj-traced
flock $LOCK env HOME=$OUT/home JAVA_TOOL_OPTIONS='-Dmaven.repo.local=$LWT_DATA_ROOT/cache/maven-repository' nice -n 10 \
  $CQ database create $OUT/mpxj-vuln-traced --language=java --build-mode=autobuild --source-root=$OUT/src-mpxj-traced --threads=4 --ram=8192
an $OUT/mpxj-vuln-traced $JQ/Security/CWE/CWE-022 --output=$OUT/CVE-2020-35460-vulnerable-cwe022-traced.sarif

# T7: a query pack older than 1.0.0 ($OLD = the older bundle; if its CLI predates Java build-mode=none, use a traced build)
cp -a $LWT_DATA_ROOT/data/subjects/src/CVE-2020-35460/vulnerable $OUT/src-mpxj-old
flock $LOCK env HOME=$OUT/home nice -n 10 $OLD/codeql database create $OUT/old-mpxj-vuln --language=java --build-mode=none --source-root=$OUT/src-mpxj-old --threads=4 --ram=8192
flock $LOCK env HOME=$OUT/home nice -n 10 $OLD/codeql database analyze $OUT/old-mpxj-vuln $OLD/qlpacks/codeql/java-queries/<pre-1.0.0>/Security/CWE/CWE-022 \
  --format=sarif-latest --output=$OUT/old-CVE-2020-35460-vulnerable-cwe022.sarif --threads=4 --ram=8192
```

**Reading the results**
- **T3 is the sanity check.** It must reproduce our standard CodeQL totals, in `CVES` order: 0, 5, 0, 1, 2, 1, 0, 26, 4.
- **Local sources (count hypothesis 2)** hold for a subject if T1 or T2 brings its total near the paper's (0, 5, 6, 22, 53, 8, 0, 6, 29) while the fix-method counts stay at the paper's (0, 2, 0, 1, 1, 1, 0 for the first seven). This hypothesis cannot bring myfaces down to 6.
- **A different pipeline (count hypothesis 1)** gains if T1 and T2 fall short, and T-A shows the 2025 rows matching per query while the pre-2025 rows differ in both directions. T9 and T7 then test built databases and an older pack.
- **The verdict gap.** Apply three rules to each vulnerable/fixed pair of SARIFs:
  - method rule: vulnerable fix-method > 0 and fixed fix-method = 0;
  - file rule: vulnerable fix-method > 0 and fixed fix-file = 0;
  - whole-version rule: vulnerable fix-method > 0 and fixed total = 0.
  Verdict hypothesis 2 fits only if mpxj and goomph come out FALSE under the whole-version rule with an alert set whose totals also match the paper's.

**Results (run 2026-11-13, 02:59–03:14, after the D-040 batch).** T-A to T6 ran 02:59–03:10; their raw output is in `standard_codeql_tests_2026-11-13.log`. A follow-up at 03:12–03:14 ran TaintedPath alone on CVE-2025-46096, both versions, under each threat model, with the same `an` settings. Its SARIFs are in `$OUT`, and T6's script scored them. Every analysis exited 0. T7 and T9 were not run: they need your approval.

| Subject (vulnerable) | Paper total | Default: total / fix-method | Local sources: total / fix-method | Paper fix-method |
|---|---|---|---|---|
| CVE-2018-1002200 plexus-archiver | 0 | 0 / 0 | 0 / 0 | 0 |
| CVE-2018-1002201 zt-zip | 5 | 5 / 2 | 5 / 2 | 2 |
| CVE-2018-1002202 zip4j | 6 | 0 / 0 | 19 / 14 | 0 |
| CVE-2020-35460 mpxj | 22 | 1 / 1 | 19 / 3 | 1 |
| CVE-2022-26049 goomph | 53 | 2 / 1 | 37 / 3 | 1 |
| CVE-2022-4244 plexus-utils | 8 | 1 / 1 | 10 / 6 | 1 |
| CVE-2023-37460 plexus-archiver | 0 | 0 / 0 | 0 / 0 | 0 |
| CVE-2011-4367 myfaces | 6 | 26 / 15 | 26 / 15 | |
| CVE-2018-1047 | 29 | 4 / 0 | 69 / 0 | |

- **T3, the sanity check, passes.** The default threat model reproduces our standard CodeQL totals exactly (0, 5, 0, 1, 2, 1, 0, 26, 4), and its fix-method counts equal the paper's on all seven subjects where the paper gives them.
- **T1 and T2 give identical results.** The `all` threat model adds nothing beyond `local` on these subjects.
- **Local sources do not explain the paper's counts (count hypothesis 2 fails).**
  - They bring mpxj (19 against the paper's 22) and plexus-utils (10 against 8) near the paper's totals.
  - They overshoot zip4j (19 against 6) and CVE-2018-1047 (69 against 29), fall short on goomph (37 against 53), and cannot lower myfaces (26 against 6).
  - They also add fix-method hits that the paper does not have: zip4j 14 against 0, plexus-utils 6 against 1, mpxj and goomph 3 against 1.
- **A whole suite does not explain them either (count hypothesis 3).**
  - T4: every standard suite (code-scanning, security-extended, security-and-quality) holds exactly TaintedPath and ZipSlip for CWE-022. The experimental suite adds FilePathInjection (CWE-073) and OpenStream (CWE-036).
  - T5: the whole security-extended suite on mpxj gives 32 alerts, not 22: 30 `java/local-temp-file-or-directory-information-disclosure`, 1 `java/zipslip` and 1 `java/redos`.
- **A different pipeline gains (count hypothesis 1).**
  - T-A, the 39 pre-2025 rows: ours equal the paper's on 9, are lower on 27, and higher on 3.
  - T-A, the 4 rows from 2025:
    - the three ZipSlip rows match exactly: djl 2, CVE-2025-49656 0, CVE-2025-53622 1;
    - the one TaintedPath row does not: CVE-2025-46096 (Solon). The paper has 12 alerts, 2 in fix methods. Ours has 0 by default and 29 with local or all sources, none in fix methods, on a database whose dependencies resolved.
  - ZipSlip's sources (archive entries) do not depend on source models, and TaintedPath's do. So the remaining candidates are a database built by compiling (T9) or another CodeQL or query-pack version (T7). Both need your approval: T9 runs the subject's own Maven build, and T7 a second CodeQL bundle (D-008).
- **The verdict gap stays open.**
  - With local sources, mpxj and goomph come out FALSE under the whole-version rule (their fixed versions have 16 and 34 alerts), and TRUE under the method and file rules.
  - That alert set's totals (19, 37) and fix-method counts (3, 3) do not match the paper's (22, 53; 1, 1). So verdict hypothesis 2 is not confirmed.
  - Verdict hypothesis 1, that Success was never computed for the pre-2025 rows, is still the simplest explanation. It cannot be tested without the authors' baseline script.
- **For our comparisons:** the standard CodeQL baseline stays as run, with the default threat model. Our counts and the paper's are not comparable for pre-2025 rows, and the paper reports no CodeQL success rate.

## 6. Replication options and cost

**What one run costs.** These rates come from the completed valid runs of the three D-040 models.

| Model | Runs used (diff) | Tokens per run | Wall time per run | Per agent window | Accepted at iteration 1 (2 windows) | Failed (11 windows) |
|---|---|---|---|---|---|---|
| Sonnet 5.5 | 5 (whole) | 129K–1.07M | 202–1,304 s | 135K tokens, 205 s | 0.27M, 7 min | 1.5M, 38 min |
| Sonnet 4.5 | 2 (CVE) | 395K–817K | 439–777 s | 242K tokens, 243 s | 0.48M, 8 min | 2.7M, 45 min |
| gpt-6.1-sol | 6 (2 whole, 4 CVE) | 874K–1.76M | 400–722 s | 408K tokens, 195 s | 0.82M, 7 min | 4.5M, 36 min |

Sonnet 5.5 uses 80K tokens per window if the 37460 run is left out; that run put a 26,684-line whole diff into its prompt.

**Options.** Each runs 3 models: Sonnet 4.5, Sonnet 5.5 and gpt-6.1-sol.

| Option | CVEs | Runs | Windows per model: paper-like (range) | Tokens, all 3 models | Agent time | Elapsed | Decision |
|---|---|---|---|---|---|---|---|
| (a) Non-holdout subjects of our 10 | 5 | 15 | 37 (10–55) | ≈29M (8–43M) | ≈6.6 h | ≈2 h | None: already inside D-040; 5 done and 3 running at 18:29 † |
| (b) All 10, including the course holdout | 10 | 30 | 63–81 (20–110) | ≈50–64M (16–86M) | ≈11–15 h | ≈3 h | Spends the course holdout (★, `docs/PILOT_PROPOSAL.md:92-102`); karaf and testng have no paper rows |
| D-040 batch (running) | 40 | 120 | 263 (80–440) | ≈207M (63–345M) | ≈47 h | ≈11 h | None; 6 runs recorded at 18:29 † |
| (c) All 48 CWE-22 CVEs | 48 | 144 | 330 (96–528) | ≈259M (75–415M) | ≈59 h | ≈14 h | Spends both holdouts (3 course, 5 paper); the 5 paper-holdout subjects are not yet prepared |
| (d) All 176 CVEs | 176 | 528 | 1,368 (352–1,936) | ≈1.07B (0.28–1.52B) | ≈244 h | ≈57 h | Evaluating beyond CWE-22 is an open scope question (D-042); 133 more subjects to prepare (time not measured); 8 CVEs cannot succeed |
| (d′) All 176, Sonnet 4.5 only | 176 | 176 | 1,368 | ≈332M | ≈92 h | ≈31 h | As (d); a fidelity check only |

**How the estimates were made**
- **Windows per run.** A run uses one analysis window plus one window per iteration: k+1 windows if it is accepted at iteration k, and 11 if it fails.
  - "Paper-like" gives each CVE the paper's outcome from `QLCoder.csv`: Iteration Count + 1 windows for a success, 11 for a failure.
  - For (b), karaf and testng count as 2–11 windows each.
  - The range runs from every run accepted at iteration 1 to every run failing.
- **Tokens** are input + cache reads + cache writes + output, summed per run as `scripts/calibration_report.py:52-58` does †. Wall time includes Phase 2 and CodeQL evaluation.
- **Failure costs are extrapolated.** All 13 runs behind these rates were accepted by iteration 3, and a failing window may use more turns.
- **Elapsed time** assumes 3 Claude and 3 Codex runs at a time, as observed at 18:29 †.
  - The two Claude models set the pace.
  - Allowing only one run per CVE at a time (D-041) puts a floor of about 2 h on the small sets.
  - CodeQL slot waits are taken as zero (D-039: "Waits so far: 0.0 s").
- **For reference,** the paper made one Sonnet 4 run per CVE (Table 7).
  - On the D-040 CVEs those runs averaged 3,214 s and 3.98M tokens, 35.7 h in total.
  - Over all 176 CVEs they took 181.5 h and cost 512.44 USD.

**Two CVEs in the D-040 set need flagging †.** Report both CVE by CVE. The paper's 26/40 counts them the same way.
- **CVE-2021-29425:** no fix method can be matched with the released labels, so neither side can succeed on it. The paper's run failed too.
- **CVE-2025-53622:** QLCoder's query for it is public in `upstream/qlcoder/query-examples-java/`, and the audit recommends excluding such CVEs (`reports/upstream_audit.md:46`). The agent cannot read the file in its sandbox, but newer models may have seen it. The paper succeeded on it.

**Model choice**
- **The paper's models cannot be rerun.** The CLI rejects `claude-sonnet-4-20250514`, and `gpt-5` is "not supported when using Codex with a ChatGPT account" (D-038).
- **Sonnet 4.5 is the closest served model** and serves as the fidelity check (D-040).
- **Sonnet 5.5 is our main model** (`docs/CALIBRATION.md:88`), so it is the adapted-QLCoder baseline that our method has to beat.
- **The two answer different questions.** Sonnet 4.5 against the paper's 26/40 tests the adaptation. Sonnet 5.5 measures the baseline we compare against.
- **Sonnet 5.5 should not be expected to match Sonnet 4 per CVE.** So far it accepts earlier (§3), which leaves our method less room to improve on it.

**Subscription metering**
- Both CLIs run on subscription logins: Claude Max 20x and ChatGPT Pro (`configs/project.yaml:24-33`). API calls are disabled (`live_enabled: false`, `:35`).
- The token totals above are not billed, but they count against the plans' usage limits, which we cannot see in advance.
- No rate card is verified (`shadow_rate_cards: {}`, `:76`), so no USD figure is given.
- A rate limit ends a run with error kind `RATE_LIMITED`. That is not a negative result; the run has to be repeated.

**Suggested order (for the operators to decide)**
1. Finish D-040.
2. Extend standard CodeQL to all prepared subjects (already planned) and run T-A.
3. Keep the course holdout unspent until the protocol is frozen.
4. Decide on (c) or (d) after D-040's result and the open scope question (D-042).

## Appendix

**How the † items were read**
- **Replication records:** `reports/replication/qlcoder_runs.jsonl:1-6` (untracked, appended live) and `pre_protocol_runs.jsonl:1-4`, read at 18:29.
  - "Running" means a folder under `$LWT_DATA_ROOT/runs` with no `run_summary.json` and a `.log` written at 18:23–18:29.
  - "Stopped" means no summary, a log last written at 18:02–18:06, and no row in either record file.
- **Tokens:** I copied `$LWT_DATA_ROOT/ledger/usage.sqlite3` and its WAL file to the scratchpad and summed them per `run_id` with the query from `scripts/calibration_report.py:52-58`.
  - Pre-protocol Sonnet 5.5 runs: 128,951 (4244), 276,064 (1002201), 1,065,496 (37460).
  - D-040, Sonnet 4.5: 394,789 (1002202), 817,402 (1002200).
  - D-040, gpt-6.1-sol: 1,189,893 (4244), 1,276,996 (37460), 1,163,704 (CVE-2016-9177), 1,761,391 (1002202).
  - Compared with the paper's Table 7 tokens, Sonnet 5.5's whole-diff runs used 10.3% (1002200), 10.0% (1002202), 4.7% (1002201), 2.3% (4244) and 26.9% (37460).
- **Pre-D-031 acceptances:** I read the driver name and result count of each accepted iteration's `*_fixed_iter_<k>_results.sarif`. All four say CodeQL, with 0 results (gpt-6-luna, 1002200), 3 (gpt-6-luna, 1002202), 4 (Haiku 5.5, 1002202) and 16 (Sonnet 5.5, 1002202).
- **Alert totals against `CodeQL.csv`:** the T-A command above, run at 18:31 on 16 manifests, 14 of them with a paper row.
- **`CodeQL.csv`, CWE-22:** 48 rows, all with Success FALSE, 21 with vulnerable-version method recall.
- **The D-040 set:** the CWE-022 rows of `QLCoder.csv`, minus the 8 CVEs held back in `reports/replication/README.md:10-15`.

**Unknowns**
- How `CodeQL.csv`'s Success column was decided, and which pipeline produced its pre-2025 rows.
- The paper's database build mode, its number of runs per CVE, its exact Sonnet 4 snapshot, and what Iteration Count means for failed CVEs.
- Whether upstream's code at b879ac2 (2026-08-28) is the code that produced the CSVs.
- The name of the threat-model option in CodeQL 2.22.2 (T0 checks this).
- Our remaining subscription quota, and the time it takes to prepare one subject (not recorded).

**Record-keeping issues noticed**
- `reports/replication/README.md:41` says "Amended at 18:20". The amendment was committed at 18:04:41 (4db72fc), before the batch's first run started at 18:07:17. The protocol order holds; only the stated time is wrong.
- Nine run folders from 18:00–18:04 have no record row (§3).
- `configs/project.yaml:87-88` still call the run caps provisional, although D-042 froze them.
- `reports/STATUS.md:104` attributes "0 of 48" to the paper. The figure is `CodeQL.csv`'s undefined Success column.