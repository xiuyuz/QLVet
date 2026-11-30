# Summaries behind the report's tables and charts

Copies of the study's generated summary files, from which the course report's tables and charts were made.
No label file, label specification or labelled program is here.
Most files name the command that wrote them in their first lines; `README.md` at the repository root maps each table and figure to them, and `REPRODUCE.md` gives the steps that regenerate them from the raw records.

Per-item data added for the report's charts:
- `protocol_a/q-*.csv`: the eight accepted replication queries' verdicts on the 41 development variants
  (from `reports/protocol_a/`, the eight runs named in `protocol_a/replication_queries.md`).
- `condition_s.csv`: standard CodeQL (TaintedPath and ZipSlip) under QLCoder's pair test, per CVE (from `reports/condition_s.csv`).
- `scale_check.csv`: the scale check per CVE and setting (from `reports/stage6/scale_check.csv`).
- `usage_table.md`: the run ledger's recorded model calls per stage, CLI and model (`scripts/usage_table.py`).
- `gpt_checker_usage.csv`: the GPT blind label checks, one row per session (from `reports/stage6/gpt_checker_usage.csv`).
