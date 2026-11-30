# Protocol A results

Each `<run_id>.csv` is the output of `python scripts/protocol_a.py <run_id>`. It
runs one QLCoder-accepted query, frozen, on its subject's reference pair and
challenges (`docs/CHALLENGES.md`).

| Column | Meaning |
|---|---|
| `challenge_id` | Neutral challenge id, or `reference-vulnerable` / `reference-fixed` |
| `base`, `family` | From the private labels (`private_evaluation/`) |
| `escapes` | Witnesses that escape the destination (`parent`, `sibling`), by the family rules |
| `label_cve`, `label_strict` | Vulnerable if `parent` escapes, or if any witness escapes (pending the user's review) |
| `label_status` | `pending` until the user signs the labels off; `reference` for the reference pair |
| `positive` | An alert's location or code-flow step lies in a target method (QLCoder's patched-method rule); empty means an evaluation error |
| `positive_with_sink` | The same, with the subject's write method also counted (zip4j: `UnzipEngine.getOutputStream`; review S3-002) |
| `alerts_in_target`, `alerts_at_sink`, `alerts_elsewhere` | Alert counts: touching a target method; touching only the write method; neither |
| `error_kind`, `result_key`, `query` | Evaluation error class, result-cache key, frozen query path |

`reports/gate_B.md` summarizes these files (`scripts/gate_b.py`), once per
rule. A query enters a rule's tables only if its reference rows show
vulnerable flagged and fixed silent under that rule. Runs listed as excluded
in `reports/calibration/README.md` (the D-031 run, and the gpt-6.1-sol runs
with web access, D-032) are left out. Their CSVs stay here as records.
