# Records written by the experiments

These are the study's raw records; `results/` holds the summaries made from them for the report, and `REPRODUCE.md` names the step that writes each one.

| Path | What it records |
|---|---|
| `replication/` | the replication of QLCoder on 40 CVEs with five models |
| `condition_s.csv` | standard CodeQL (TaintedPath and ZipSlip) under QLCoder's pair test, per CVE |
| `baselines/` | CodeQL's PartialPathTraversal query on the development programs and their variants |
| `protocol_a/` | the accepted replication queries' verdicts on the labelled variants of the development CVEs |
| `memory/` | the earlier memory designs and their pilot, and the reference rule of the running example |
| `stage6/` | the main study: the rule memory and its admission records (`library/`), the frozen records before scoring, and the scale check of the pair test |
| `fresh-v2/`, `variant_triage/` | the fresh test's queue of CVEs and the triage that chose them |
| `r/` | runs of the first design, in which an agent revises its query on labelled variants |
| `components/` | an early extraction of a query's protection component |
| `subjects.csv`, `subject_candidates.csv` | the study's subjects and the candidates they were chosen from |
| `runs.csv`, `predictions.csv`, `cases.md`, `summary.json`, `usage.csv` | the evaluator's pooled records of runs, verdicts, cases and model usage |
| `evaluate_parity.md`, `span_parity.json`, `protocol_a_label_views.md`, `stage6_selection.json` | the evaluator's consistency checks and the main study's selection record |
| `upstream_audit.md` | our audit of QLCoder's code, which found the three hazards that the replication removes |

The notes in these folders cite decisions as `D-0xx`; these refer to the project's development log, which is not published.
