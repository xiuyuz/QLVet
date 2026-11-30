# Stage 6 at QLCoder's scale: the pair-test scale check

An extension for the course report, approved by the user (23 Nov). It asks how the Stage 6 method compares with
QLCoder at QLCoder's own scale, the 40 path-traversal CVEs of the replication (D-040), when labelled test programs
exist for only a few CVEs. It uses QLCoder's own yardstick, the pair test, and nothing else. Stage 6's frozen
protocol (`docs/STAGE6_PROTOCOL.md`, launched at 4559b9f) is untouched: no held-out step, label or score is read or
changed, and this check is reported apart from it.

**CVEs.** The 40 CVEs of `reports/replication/qlcoder_runs.jsonl`, minus:
- by CVE: the five library sources of `configs/split.yaml` (CVE-2018-1002200, development, codehaus-plexus/
  plexus-archiver; CVE-2018-1002201, library_source, zeroturnaround/zt-zip; CVE-2018-1002202, development,
  srikanth-lingala/zip4j; CVE-2022-4244, library_source, codehaus-plexus/plexus-utils; CVE-2023-37460,
  library_source, codehaus-plexus/plexus-archiver), and any CVE that `configs/split.yaml` puts in a source's origin
  group (zip-slip-2018, plexus-utils-2022, plexus-archiver-2023) or related group (plexus, zt-zip, zip4j);
- by repository owner: any CVE whose repository (`reports/subjects.csv`) has a source repository's owner
  (codehaus-plexus, zeroturnaround, srikanth-lingala);
- any held-out subject (roles course_holdout and paper_holdout), whose data is never opened.

Verified on the records (`python scripts/stage6_scale_check.py plan`, and a test): only the five sources drop out.
None of the other 35 is in `configs/split.yaml`, and none of their 17 repository owners is one of the three. So 35
CVEs remain. No record says which disclosure each of them belongs to, so the offer's leave-group-out check sees each
with its repository as its related group and, **by assumption**, its own CVE as its origin group. Under that
assumption no library entry is excluded for its groups.

**Queries.** Sonnet 5.5's replication run per CVE (one each, accepted or not: 29 accepted, 6 not). The query is the
run's accepted one, or, for a run that accepted none, its last compiling query (as `stage6_target.query_record` keeps
a rejected diagnostic). These runs predate frozen packs (S6R-001), so the query is frozen here from the run's own
files (`qlfiles.freeze_query`), with its hash.

**Per query**, with Stage 6's code (`lwt.stage6_target`, `lwt.stage6`, `lwt.protection`), adding a driver only
(`scripts/stage6_scale_check.py`):
1. **Factoring.** One Sonnet 5.5 window (claude-code) factors the query into the slot, as Stage 6 does
   (`stage6_target.factoring` and `factor_run`: public inputs only, the CodeQL language server only, no retrieval,
   each window's startup record checked). The ledger's stage is `stage6-scale`, so these windows are never counted as
   Stage 6's. The window names a fix method of the vulnerable version (`refine_run.Target`), so **three CVEs get no
   factoring**: CVE-2021-29425 (no production fix method at all), CVE-2022-22931 and CVE-2022-26884 (their fix
   methods exist in the fixed version only). Coverage: the swap arms on at most 32 CVEs, fewer where a factoring is
   rejected, stops or fails (its swaps are then not built, as Stage 6 counts an integration failure); the original
   arm and standard CodeQL on all 35.
2. **Offer**, from each frozen fit (`$LWT_DATA_ROOT/data/stage6/library/main/fit1` and `fit2`, the launch's fits):
   `stage6_target.offer`, with the same eligibility, ranking and historical consistency check; only "kept" is
   offered, otherwise the method falls back, counted with its reason.
3. **Arms**, built by `stage6_target.arms` from the factored host: original (QLCoder's query untouched), none,
   built-in, learned and learned without prerequisites (`slot_library(conditions=False)`). A manifest's CWE-22 is
   read as CWE-022 for the built-in arm (three manifests write it so; `plan` checks the lookup for every CVE).
   Without an offer, the learned arm is the original query and the arm without prerequisites is not built, as in
   Stage 6.
4. **Evaluation**: each distinct arm pack, keyed by its **complete pack digest** (the swaps share `query.ql` and differ
   in their slot library), and standard CodeQL's two queries (TaintedPath, ZipSlip), on the CVE's reference pair, the
   vulnerable and fixed databases of the replication (`refine_run.public_reference_cases`).

**Departure: no diff review.** Stage 6's operator reads each accepted factoring's whole-pack diff, and a rejected diff
removes the swaps. Here factorings are accepted automatically. So the swaps' results measure a slot swap on an
automatically accepted host; a change they show is not attributed to protection wiring alone. Every diff is saved
(`$LWT_DATA_ROOT/data/stage6-scale/<CVE>/factoring.diff`) and listed (`diffs` writes
`reports/stage6/scale_check_diffs.md`); `diffs --sample 5` draws five of the accepted factorings' diffs at random, its
seed recorded, and the coordinator reads them before the table is final.
These CVEs are not held out.

**Scoring: QLCoder's yardstick, by the replication's own matcher.** Each SARIF is evaluated by upstream's per-database
evaluation (`EvaluationCalculator` on `QueryEvaluator`), imported from the replication run's own copy of QLCoder as
the adapter imports it (`lwt.qlcoder_adapter.configure_upstream`; no agent runs), with that run's class and method
tables. Upstream made a version's table only when a query had results there; a missing one is made by upstream's own
query on the same database. Upstream matches a SARIF with code flows by its flow steps: a result hits a fix method when
one of its steps lies in it. A SARIF without code flows is matched by its results' primary locations. An evaluation
counts as run by the adapter's rule (`qlcoder_adapter.evaluated`). The pair test is the replication's rule (D-031): the query
compiles, both versions are evaluated, the vulnerable version has a result through a fix method, and the fixed version
has none. `python scripts/stage6_scale_check.py reproduce` checks this matcher against the replication itself: on each
archived SARIF of the 35 runs, it must give the evaluation upstream wrote beside it (recall, method hits, results).
Before launch it gave all 212; tests check CVE-2023-46749's four and that run's recorded verdicts.
- **Unscorable**: a CVE with no annotated production fix method in upstream's list (CVE-2021-29425) stays in the 35
  and in the replication's acceptance count, but gets its own status and is outside every evaluated, rescue and
  regression denominator, for every arm and for standard CodeQL. Scorability comes from the selected run's own
  annotations (its `fix_info.csv`, read by upstream's own filter), never from the predictions, so a partial table
  counts the same 34 scorable CVEs.
- **A query that does not compile fails** (upstream's first condition). **Errors** (an analysis or evaluation that did
  not run) are never passes or fails, and are counted apart, as are arms not built.
- **Per arm, and for standard CodeQL on the same 35 CVEs**: pair passes over the evaluated CVEs, each with its own
  coverage. Every comparison, with the original arm and with standard CodeQL, is on the CVEs both evaluated, and gives
  that number and both sides' passes: against the original, rescues (the original fails, the row passes) and
  regressions (the reverse); against standard CodeQL, the CVEs only one side passes. Standard CodeQL is compared with
  the original arm the same way. The archived baselines check that comparison: by the same rule on the 34 scorable
  CVEs, the replication's acceptance and `condition_s.csv` give QLCoder 29 passes and standard CodeQL 2, so 0 rescues
  and 27 regressions. Per fit, offers and fallbacks by reason.
- **Fixed-side alerts**, inside and outside the fix methods, each with its own coverage: the CVEs whose fixed version
  was measured (a missing measurement is null, never 0; an unscorable CVE has no fix method and is left out). By the
  replication's matcher (results through a fix method, and the rest) and by the **local matcher**
  (`lwt.protocol_a.classify`, which `reports/condition_s.csv` used: alerts touching a fix method, and the rest).
  Each arm is compared with standard CodeQL on the CVEs where both were measured, and, for the local matcher, with
  `condition_s.csv`'s row on the CVEs where the row has no error.
- **Checks**: the original arm against the replication run's acceptance; standard CodeQL by both matchers against its
  frozen row (`condition_s.csv`, every field kept as written in the generated CSV, its fix methods' text included). Method-hit parity between the two matchers
  (per query and version, whether each finds a result in a fix method, with every disagreement) is reported apart
  from the pair test.

**What it is not.** No variant, label or one-edit pair is used, so this says nothing about §5's success rule; the
pair test is the only yardstick, on the historical pair that QLCoder used during synthesis and that the offer uses
for its vulnerable-side check. The fits were built on the five sources, so the 35 CVEs are unseen by the library, but
QLCoder's queries for them were made in the replication. Results are reported per arm with their denominators, in a
generated table, with a short note.

**Limits and isolation.** At most two model windows at a time (two CVE processes, each holding its CVE's lock, D-047),
so the held-out runs keep their quota; CodeQL within the wrapper's limits. The main study's quota comes first: once a
factoring window is stopped by a rate limit, the check pauses (`paused.json`; no CVE starts until the operator removes
it), and the stopped factoring keeps its record, as Stage 6's does. No paid API. Nothing of a held-out subject
and nothing under `private_evaluation/` is opened; the pair test needs no label. Records go under
`$LWT_DATA_ROOT/data/stage6-scale/<CVE>/`, each written once, so a restart resumes.

**Outputs.** `python scripts/stage6_scale_check.py table` writes `reports/stage6/scale_check.md` and `.csv` from
the records, and `diffs` the diff list; a short results note follows the run. No model window runs before the
protocol and the driver pass review.

## Run record (23 Nov)
- The run started at 19:46 from 6afb5a0, with round 3 of the table review pending (S6-SC-010); 60c2f34 is the
  reviewed reporting revision, which generated the table. All 35 CVEs ended by 23:23, with no rate-limit pause.
- **Spot check of the automatic factoring acceptance** (`diffs --sample 5`, seed 104897761), read by the coordinator
  under Stage 6's §2 rule: CVE-2014-7816, CVE-2018-1047, CVE-2018-9159 and CVE-2023-41044 move QLCoder's sanitizer
  verbatim into the slot (clean). **CVE-2022-34662 is an incomplete extraction**: the slot received only a type barrier
  (primitive and boxed types), while the host's `Sink` keeps QLCoder's protection filter `not
  methodHasTraversalCheck(m)`, so every swapped arm on that CVE inherits QLCoder's own protection. Under Stage 6's
  rule it would have been rejected. One of five sampled factorings: the departure is not negligible. It tends to
  preserve the original arm's behaviour in the swapped arms on that CVE; the direction of any aggregate bias is left
  open (the report fact check, R-010, corrected the first wording, "it can understate, not cause, the regressions").
