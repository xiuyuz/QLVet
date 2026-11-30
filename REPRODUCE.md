# Reproducing the study, step by step

This guide maps each result of the course report, which is submitted separately, to the commands and records that produce it.
For each step it gives what the step reproduces, what it requires, the commands and what they write.
Run each command from the root of this repository, after `source scripts/env.sh`.
Steps 1 to 8 cover the replication of QLCoder and the study of rule swap, from cheap to expensive.
Steps 9 to 11 cover the extension, extend-then-verify, in the order its records were made.

One thing is not published.
The study's records live on its data root, `$LWT_DATA_ROOT` (about 2 TB); steps 2 to 7 and 9 to 11 read it, and step 8 builds its own records from public sources.
The label registries are published: `private_evaluation/` holds the development labels, and `labels/main-study/`, `labels/extension/` and `labels/fresh/` hold the registries that scored the main study, its extension and the fresh test. A step that scores a bundle runs with the matching registry in place of `private_evaluation/`, for example after `mv private_evaluation private_evaluation.dev && ln -s labels/main-study private_evaluation` (each registry also holds the development labels).

## Setup

Requires: Linux x86-64, CPUs only, git, a JDK 17, Node.js 20.20.2 with npm 10.8.2, network access to GitHub, PyPI and Maven Central, and disk for the data root: about 300 GB for a full rerun of steps 2 to 8, more with steps 9 to 11 (the study's CodeQL databases took 469 GB).

    scripts/bootstrap.sh                 # uv 0.13.6, Python 3.11.18, CodeQL 2.22.2, codeql-lsp-mcp; each hash-verified
    scripts/provision_cli.sh             # Claude Code 2.1.322 and Codex 0.167.0, pinned in configs/harness.lock.json
    source scripts/env.sh                # PATH, PYTHONPATH=src, each cache under $LWT_DATA_ROOT

`LWT_DATA_ROOT` defaults to `~/qlvet-data`; export it before `source scripts/env.sh` to use another folder.
The bootstrap creates `$LWT_DATA_ROOT/secrets` with mode 700, the only place where credentials may live.
Agents run through the operator's own logged-in CLIs, so log in to Claude Code and Codex with a subscription account before any step that calls a model.
No step uses an API key, and `billing.api.live_enabled` stays `false` in `configs/project.yaml`; before any model call, read the hard rules in `AGENTS.md`.

## 0. The summaries behind the report

Requires: this repository only; no data root, setup, model, CodeQL or network.
`results/` holds copies of the study's summary files (about 1 MB, no label file), from which the report's tables and charts were made; `results/README.md` gives their provenance.
The table "Where each table and figure comes from" in `README.md` names, for each table and figure, its summaries and the step below that makes them from the raw records.

## 1. The offline tests

Requires: the environment of the setup; no model and no data root.

    python -m pytest -q                                  # the offline tests, CodeQL tests included; live tests are deselected
    python -m pytest -q -m "not codeql and not live"     # the faster part, without the CodeQL CLI
    python -m pytest -q results/tables/test_make_tables.py   # the 44 tests of the main study's pinned table generator
    LWT_FRESH_TABLE_GENERATOR=results/tables/make_fresh_table.py python -m pytest -q tests/test_fresh_tables.py

A command-line `-m` replaces the default `-m 'not live'`, so a bare `-m "not codeql"` would also run the `live` tests, which call models; name both markers, as above.
`tests/test_fresh_tables.py` also runs the extension's fresh-table generator on a synthetic fresh test, and skips those tests unless it finds the generator, which the last command names.
Tests that read prepared subjects or recorded results of the study's machine skip themselves elsewhere, so a machine without the data root runs fewer of them.

## 2. The held-out scores, from the recorded bundles

Reproduces: the scores and success-rule decisions of the main study (goomph and karaf) and of the extension (Kubernetes, pf4j, OpenRefine and Widoco).
Requires: the two scored bundles, the challenge records under `$LWT_DATA_ROOT/data/challenges/` (case manifests, source trees and database metadata, with no preparation marker left), and the registry that scored each bundle.
The scorer reads labels and label specifications from that registry: `labels/main-study/` for `export`, `labels/extension/` for `export-extra`.
The scores are also summarized in `results/main-report.md`, `main-decisions.json`, `extra-report.md` and `extra-decisions.json`.

A bundle is one folder that holds a study's results:

| File | Contents |
|---|---|
| `draws.jsonl`, `targets.json`, `assembly.json` | the exported draws, the scorer's schedule, the switch records and the audit of superseded work |
| `predict.json`, `predictions.jsonl` | the evaluated draws, and one prediction per target, draw, setting and program |
| `labels_final.json` | the final label record: the accepted drops and the families left undecided |
| `report.md`, `decisions.json` | the scorer's report, with its false-alarm rates, and the success rule's decision per target and draw |

The main study's bundle is `$LWT_DATA_ROOT/data/stage6/export`, and the extension's is `export-extra` beside it.
Run each command from a checkout whose `private_evaluation/` holds the registry that scored its bundle: `labels/main-study/` for `export`, `labels/extension/` for `export-extra`.
Each command repeats the one in its report's header, but writes to a scratch folder, so the recorded files stay untouched.
If an input is missing or detectably inconsistent with the bundle, the scorer stops with an error that names the CVE and its draws, and writes nothing.

    D=$LWT_DATA_ROOT/data/stage6
    S=$(mktemp -d)
    python -m lwt.stage6_scoring report "$D/export/draws.jsonl" "$D/export/predictions.jsonl" --out "$S/report.md" \
        --schedule "$D/export/targets.json" --decisions "$S/decisions.json" \
        --level method --twin-rule named_edit --statuses accepted --title "Stage 6 scores"
    python -m lwt.stage6_scoring report "$D/export-extra/draws.jsonl" "$D/export-extra/predictions.jsonl" \
        --out "$S/report-extra.md" --schedule "$D/export-extra/targets.json" --decisions "$S/decisions-extra.json" \
        --level method --twin-rule named_edit --statuses accepted --title "Stage 6 scores (extra targets)"
    # an exact replay: the chain prints only "exact replay" and exits 0
    same='import json, sys; a, b = (json.load(open(p)) for p in sys.argv[1:]); sys.exit(f"{sys.argv[1]} differs from {sys.argv[2]}" if a != b else 0)'
    python3 -c "$same" "$S/decisions.json" "$D/export/decisions.json" &&
    python3 -c "$same" "$S/decisions-extra.json" "$D/export-extra/decisions.json" &&
    diff -u -I '^Generated by ' "$S/report.md" "$D/export/report.md" &&
    diff -u -I '^Generated by ' "$S/report-extra.md" "$D/export-extra/report.md" &&
    echo "exact replay"

A replay is exact only if all four comparisons pass; only the reports' "Generated by" line, which records the command and the time, may differ.
The scorer never overwrites an existing output (`--replace` is a deliberate rewrite), so a replay into the bundle itself is refused.
Any other result is an alternative analysis, kept beside the recorded one.

## 3. The study's generated tables

Reproduces: the main study's tables, from recorded results, with no model and no CodeQL.
Requires: the bundles, the evaluator's summary (`reports/summary.json`, from step 6's §9), the library records and the ledger.
The generator is a copy of the main study's pinned one, `results/tables/make_tables.py`, whose data root follows `LWT_DATA_ROOT` (default `~/qlvet-data`); the freeze manifest (`reports/stage6/freeze_manifest.json`) records the original's SHA-256, and `results/tables/README.md` gives the edit.

    UNTIL=2026-11-23T09:45:00+00:00      # the ledger as of 17:45 SGT
    T=$(mktemp -d)
    python3 -I results/tables/make_tables.py --bundle "$D/export" --summary reports/summary.json \
        --library-record reports/stage6/library/main --until "$UNTIL" --out "$T"
    diff -r -I '^%' -I TablesGenerated -x README.md -x '*.py' -x __pycache__ -x 'tab_extend_*.tex' "$T" results/tables   # prints nothing

With `D` as in step 2, it writes `tab_rq1_variants.tex`, `tab_heldout_pairs.tex`, `tab_heldout_draws.tex`, `tab_costs.tex`, `tab_ledger.tex`, `tab_library.tex` and `meta.tex`, each headed by the SHA-256 of each input it read.
The `diff` compares them with the copies in `results/tables/`; the extension's two tables are left to step 11.
It skips the `%` comment lines and the generation-time macro, which record the generation time, the checkout and commit each input was read from, and the ledger file's digest.
The ledger grows as later calls are recorded, and the `--until` cut keeps the tables identical.

**Paths.** The generator reads three inputs under `$LWT_DATA_ROOT`: the ledger, the library batch, and the schedules that the bundle's `assembly.json` exported (`data/stage6/<schedule>/`).
`--ledger` and `--library-batch` point the first two elsewhere.
An input it cannot read can leave placeholder cells, which the `diff` then shows.

Three more generators in `results/tables/` write tables from the study's records, beside themselves unless `--out` names another place:
- `python3 -I results/tables/make_standard_row.py --standard "$D/export-standard/standard.json"` regroups the held-out table with the two baselines (`tab_heldout_pairs_standard.tex`);
- `python3 -I results/tables/make_targets_table.py --bundles "$D/export" "$D/export-extra" --standards "$D/export-standard" "$D/export-extra-standard"` writes the six-target table (`tab_all_targets.tex`);
- `python3 -I results/tables/make_scale_table.py --repo . --ref '' --path reports/stage6/scale_check.csv` writes the scale-check table (`tab_scale_check.tex`) from step 5's CSV.

The final report prints none of these tables as they are; its tables and charts were made from copies of them and of other records, kept in `results/`.

## 4. Standard CodeQL on the labelled programs

Reproduces: standard CodeQL on both bundles' programs and pairs; each run pools the alerts of CodeQL's TaintedPath and ZipSlip queries and scores them with the settings' own rules.
Requires: the bundles, the case databases that the scorer's `predict` built, and, as in step 2, the registry that scored each bundle.
`results/main-standard.md` and `extra-standard.md` summarize its output.

    S=$(mktemp -d)
    python -m lwt.stage6_scoring standard --bundle "$D/export" --out "$S/standard-main"
    python -m lwt.stage6_scoring standard --bundle "$D/export-extra" --out "$S/standard-extra"
    # an exact replay: the chain prints only "exact replay" and exits 0
    same='import json, sys; a, b = ({k: v for k, v in json.load(open(p)).items() if k not in ("at", "code", "bundle")} for p in sys.argv[1:]); sys.exit(f"{sys.argv[1]} differs from {sys.argv[2]}" if a != b else 0)'
    diff -u -I '^Generated by ' "$S/standard-main/standard.md" "$D/export-standard/standard.md" &&
    diff -u -I '^Generated by ' "$S/standard-extra/standard.md" "$D/export-extra-standard/standard.md" &&
    python3 -c "$same" "$S/standard-main/standard.json" "$D/export-standard/standard.json" &&
    python3 -c "$same" "$S/standard-extra/standard.json" "$D/export-extra-standard/standard.json" &&
    echo "exact replay"

Each run writes `standard.json` and `standard.md` (the recorded ones are in `$D/export-standard` and `$D/export-extra-standard`), never into the bundle and never over an existing output.
`standard.md` may differ only in its "Generated by" line, and `standard.json` only in `at` (the time), `code` (the code state that ran) and `bundle` (where the bundle was read from); the inputs' and queries' hashes, the scores and the CodeQL version must match.
A replay takes about a minute per bundle, since CodeQL reuses its cached results.

## 5. The scale check of the pair test

Reproduces: the scale check, which runs the main study's method on 35 replication CVEs and judges each setting by QLCoder's pair test alone, reading no label.
Requires: the 35 replication runs of Sonnet 5.5 and their CodeQL databases, the two frozen library fits under `data/stage6/library/main`, and Claude Code for one factoring window per CVE; `results/STAGE6_SCALE_CHECK.md` gives the check's protocol.

    python scripts/stage6_scale_check.py plan                    # the CVEs, their queries and readiness (offline)
    python scripts/stage6_scale_check.py run --workers 2         # each CVE's steps, at most 2 model windows at a time
    python scripts/stage6_scale_check.py table --out reports/stage6
    python scripts/stage6_scale_check.py diffs --sample 5        # the factoring diffs, and a random sample to read
    python scripts/stage6_scale_check.py reproduce               # the replication's matcher on the runs' own results

Each CVE's records go to `$LWT_DATA_ROOT/data/stage6-scale/<CVE>/`, each written once, so a restart resumes; `table` writes `reports/stage6/scale_check.csv` and `scale_check.md`, from which step 3 makes the scale-check table.
The factorings are accepted automatically, a departure from the main study that the report states, and the driver assumes one disclosure group per CVE.
The cohort is the replication set without the five library sources and their groups, whatever the split later says; it keeps the recorded 35 CVEs, among them four that later became targets of the extension, for which the check uses only their public replication inputs.

## 6. A full rerun of the main study

Reproduces: the main study from launch to scoring: the draws, the label chains, the bundle `$D/export`, its scores and the evaluator's summary.
Requires: both CLIs, the frozen library fits, about 300 GB for the data root, and about a day of runs; the main study took about eight hours from launch to scoring, on a 128-core machine.
The frozen fits and their batch records (`fits.jsonl`, `attempts.jsonl`) are on the study's data root. `reports/stage6/library/main/` publishes each fit's rules for inspection, with paths redacted, so its summaries no longer match the digests that the runner checks.
The label chains write the evaluator registry into `private_evaluation/`, and the later parts read it; the study's own registries are `labels/main-study/` and `labels/extension/`.
The commands are the study's frozen sequence, in parts §0 to §10.
Run long jobs in their own process group (`setsid`), and stop one with `kill -TERM -- -PGID`, never with `pkill -f`.

    D=$LWT_DATA_ROOT/data/stage6
    FITS=$D/library/main                               # the frozen fits fit1 and fit2
    MPXJ=CVE-2020-35460 GOOMPH=CVE-2022-26049 KARAF=CVE-2022-22932
    OUT=$D/export
    UNTIL=2026-11-23T09:45:00+00:00                    # the ledger as of 17:45 SGT

    # §0 the freeze, with the approval's time and approver (this and the two pre-scoring records below check the
    #    development history and protocol documents, which the release leaves out; their outputs are committed
    #    under reports/stage6/)
    python scripts/stage6_freeze_manifest.py --approved-at "$APPROVED_AT" --approved-by "$APPROVED_BY"
    # §1 one schedule per target (one draw per fit) and one label chain per target, started together
    setsid python -m lwt.stage6_target run --name stage6-goomph --target "$GOOMPH" \
        --fit "$FITS/fit1" --fit "$FITS/fit2" --batch main > "$D/stage6-goomph.run.log" 2>&1 < /dev/null &
    setsid python -m lwt.stage6_labels run --cve "$GOOMPH" > "$D/labels-$GOOMPH.log" 2>&1 < /dev/null &
    #     (the same two commands for mpxj and karaf; status: python -m lwt.stage6_labels status --cve CVE)
    # §2 the operator reads each accepted factoring's diff and records a disposition
    python -m lwt.stage6_target read-diff --name stage6-goomph --target "$GOOMPH" --draw 1 --disposition accepted
    # §3 the switch records, once each label chain has ended
    CUTOFF=$(TZ=Asia/Singapore date +%Y%m%dT%H%M%S)
    python scripts/stage6_switch.py --cve "$MPXJ" --cve "$GOOMPH" --cve "$KARAF" --at "$CUTOFF"
    # §5 the freeze check of each qualifying schedule, then the assembly
    python -m lwt.stage6_target freeze-check --name stage6-goomph
    python -m lwt.stage6_target assemble --schedule stage6-mpxj --schedule stage6-goomph --schedule stage6-karaf \
        --switch "$D/switch/$MPXJ-$CUTOFF.json" --switch "$D/switch/$GOOMPH-$CUTOFF.json" \
        --switch "$D/switch/$KARAF-$CUTOFF.json" --backup stage6-karaf --cutoff-decision D-074 --out "$OUT"
    # §6 the pre-scoring record, committed before any hidden scoring
    python scripts/stage6_freeze_manifest.py --pre-scoring --bundle "$OUT"
    # §7 the label disposition: agreement, drops, disagreements, then the final record
    python -m lwt.stage6_labels agreement --bundle "$OUT"
    python -m lwt.stage6_labels drops --bundle "$OUT"
    python -m lwt.stage6_labels disposition --bundle "$OUT" --show-disagreements
    python -m lwt.stage6_labels disposition --bundle "$OUT" --final
    # §8 scoring into the bundle
    setsid --wait python -m lwt.stage6_target predict --bundle "$OUT" && \
        python -m lwt.stage6_scoring report "$OUT/draws.jsonl" "$OUT/predictions.jsonl" --out "$OUT/report.md" \
        --schedule "$OUT/targets.json" --decisions "$OUT/decisions.json" \
        --level method --twin-rule named_edit --statuses accepted --title "Stage 6 scores"
    # §9 the evaluator, on the main study's subjects and the ledger as of 17:45 SGT
    python -m lwt.evaluate --out reports/ --stage6 "$OUT" --labels private_evaluation --until "$UNTIL"
    # §10 the study's generated tables (step 3)

Three operator steps sit between these commands:
- §2: the operator reads each factoring's diff and accepts it only if it moves the query's protection logic into the slot and nothing else;
- §4: the cut of karaf's second draw, used only if time runs out; this study did not use it;
- §7: the operator decides each standing drop in `private_evaluation/<CVE>.drops.csv`, and each label disagreement in `private_evaluation/<set>.resolutions.csv`, before the final record.

A rerun of §6 and §9 writes over the committed `reports/stage6/pre_scoring_record.*` and the evaluator's outputs in `reports/`, which `git diff` then compares.

## 7. The extension to four more targets

Reproduces: the extension's run: its draws and label chains, the bundle `export-extra`, its scores and standard CodeQL on its programs.
Requires: as step 6, with the target records of `configs/extra_targets/`.
Run it from a second checkout of this repository, such as a git worktree, so that its `private_evaluation/` keeps the extension's labels apart from the main study's, as in the recorded run.
That registry is `labels/extension/`.
In the recorded run Maven Central answered HTTP 429, so the builds used Google's mirror of Maven Central, which serves the same artifacts with Central's checksums; `LWT_MAVEN_CENTRAL` names it.
The commands follow the run's records: the switch records, the bundle's `assembly.json`, the pre-scoring record and the scorer's headers.

    export LWT_MAVEN_CENTRAL=https://maven-central.storage-download.googleapis.com/maven2   # unset, builds use Maven Central
    D=$LWT_DATA_ROOT/data/stage6
    FITS=$D/library/main
    X=$D/export-extra
    # §1 per target: Kubernetes, pf4j, OpenRefine, Widoco and quarkus-openapi-generator; pf4j shown
    setsid python -m lwt.stage6_target run --name stage6-extra-pf4j --target CVE-2023-40828 \
        --fit "$FITS/fit1" --fit "$FITS/fit2" --batch main > "$D/stage6-extra-pf4j.run.log" 2>&1 < /dev/null &
    setsid python -m lwt.stage6_labels run --cve CVE-2023-40828 > "$D/labels-CVE-2023-40828.log" 2>&1 < /dev/null &
    # §2 a diff disposition per draw (all ten accepted)
    python -m lwt.stage6_target read-diff --name stage6-extra-pf4j --target CVE-2023-40828 --draw 1 --disposition accepted
    # §3 the switch records of the five targets, once each label chain had ended
    CUTOFF=20261124T013642                                        # as run; a rerun takes the time the records are made
    python scripts/stage6_switch.py --cve CVE-2020-8570 --cve CVE-2023-40828 --cve CVE-2023-37476 \
        --cve CVE-2022-4772 --cve CVE-2026-40180 --at "$CUTOFF"
    # §5 a freeze check per schedule, then the assembly of the five schedules
    for s in kubernetes pf4j openrefine-untar widoco quarkus-openapi; do
        python -m lwt.stage6_target freeze-check --name stage6-extra-$s
    done
    python -m lwt.stage6_target assemble --schedule stage6-extra-kubernetes --schedule stage6-extra-pf4j \
        --schedule stage6-extra-openrefine-untar --schedule stage6-extra-widoco --schedule stage6-extra-quarkus-openapi \
        --switch "$D/switch/CVE-2020-8570-$CUTOFF.json" --switch "$D/switch/CVE-2023-40828-$CUTOFF.json" \
        --switch "$D/switch/CVE-2023-37476-$CUTOFF.json" --switch "$D/switch/CVE-2022-4772-$CUTOFF.json" \
        --switch "$D/switch/CVE-2026-40180-$CUTOFF.json" --cutoff-decision D-074 --out "$X"
    # §6 the pre-scoring record, beside the main study's
    python scripts/stage6_freeze_manifest.py --pre-scoring --bundle "$X" --out reports/stage6/extra
    # §7 the label disposition, after backing up the main study's final record
    cp -p "$D/labels/final.json" "$D/labels/final.main-20261123T2230.json"      # the recorded backup
    python -m lwt.stage6_labels agreement --bundle "$X"
    python -m lwt.stage6_labels drops --bundle "$X"
    python -m lwt.stage6_labels disposition --bundle "$X" --show-disagreements
    python -m lwt.stage6_labels disposition --bundle "$X" --final
    # §8 scoring, then the standard queries on the same programs
    setsid --wait python -m lwt.stage6_target predict --bundle "$X" && \
        python -m lwt.stage6_scoring report "$X/draws.jsonl" "$X/predictions.jsonl" --out "$X/report.md" \
        --schedule "$X/targets.json" --decisions "$X/decisions.json" \
        --level method --twin-rule named_edit --statuses accepted --title "Stage 6 scores (extra targets)"
    python -m lwt.stage6_scoring standard --bundle "$X" --out "$D/export-extra-standard"

The other schedules are `stage6-extra-kubernetes` (CVE-2020-8570), `stage6-extra-openrefine-untar` (CVE-2023-37476), `stage6-extra-widoco` (CVE-2022-4772) and `stage6-extra-quarkus-openapi` (CVE-2026-40180).
The assembly exports each target that qualifies; quarkus-openapi-generator, whose label chain ended unavailable, stays in the audit.
The extension's `--final` writes the shared `$D/labels/final.json`, so the main study's copy is backed up first; the main bundle keeps its own copy as `labels_final.json`.
A rerun that should keep the recorded results writes to folders other than `export-extra` and `export-extra-standard`.

**Hazard.** Do not freeze a new rule library from this repository.
Its split now includes the extension's targets, and the library's leak check would read "java", the bare name of `kubernetes-client/java`, in each card.

## 8. The replication of QLCoder

Reproduces: the replication of QLCoder on 40 CVEs, and standard CodeQL under QLCoder's pair test on each subject.
Requires: both CLIs, the 40 replication subjects with their databases, QLCoder's retrieval corpus, and several hours of runs.

The published records give the replication table directly, with no model or CodeQL:

    python3 -I scripts/replication_table.py --md /tmp/results.md && diff /tmp/results.md reports/replication/results.md   # prints nothing

A rerun first sets these records aside, because the runner skips each CVE and model already recorded in `reports/replication/qlcoder_runs.jsonl`, and the tabulator reads that file:

    mv reports/replication/qlcoder_runs.jsonl reports/replication/qlcoder_runs.published.jsonl
    scripts/build_corpus.sh corpus-20261111                            # the retrieval corpus that each run copies (CodeQL docs, CWE, NVD)
    python scripts/prepare_subject.py CVE-2018-1002200 [CVE ...]       # sources, fix diff, both databases
    python scripts/replicate.py --models claude-code:claude-sonnet-4-5-20250929,claude-code:claude-sonnet-5-5,claude-code:claude-haiku-4-5-20251001,codex:gpt-6.1-sol,codex:gpt-6-luna \
        --claude 3 --codex 3 CVE ...
    python scripts/replication_table.py --md reports/replication/results.md
    python scripts/condition_s.py > reports/condition_s.csv            # the standard queries on each subject
    python scripts/protocol_a.py RUN_ID                                # Figure 5: one accepted query on its development variants

`reports/replication/README.md` gives the protocol, the 40 CVEs and the pass rule fixed in advance.
Each run's record is one row of `reports/replication/qlcoder_runs.jsonl`, and its workspace lies under `$LWT_DATA_ROOT/runs/<run_id>/`.
Figure 5 scores the eight queries that QLCoder accepted on the two development CVEs with four models; each CSV in `reports/protocol_a/` is named after its run, and `reports/protocol_a/README.md` gives the columns.

## 9. Extend-then-verify: the post-hoc replay of the frozen method

Reproduces: the revised method and its ablations as new arms of the 12 first-round draws of the six labelled targets, beside the recorded arms and on the recorded programs; and its ladders on the scale check's factored CVEs.
Each draw's ladders are selected by QLCoder's own pair test on the target's public reference pair, as in the fresh test.
The replay is development evidence, not a test: the revised method was designed on these six targets.
Requires:
- the study's data root at its recorded path, `$LWT_DATA_ROOT`, or a complete copy at that same path: the replay's records name absolute paths in it, and it reads, among other things, the run workspaces, the factored packs, the frozen fits and freeze records, the public sources and the databases;
- for `predict`, `score`, `diffs` and `compare`, the registry that scored each bundle (step 2): `labels/main-study/` or `labels/extension/`;
- CodeQL, with no model call: the recorded replay took 44 minutes.

`scripts/stage6_v3_proto_replay.py` runs the replay harness, `scripts/stage6_v2_replay.py` with `scripts/stage6_union_explore.py`.
Both are vendored byte-identical and imported from the wrapper's own folder, so no git history is needed; `scripts/vendored.json` records their origin and digests, and `tests/test_vendored_scripts.py` checks the digests.
The recorded replay's tag, which names its folder under `$P`, is `28be32d`.

    P=$LWT_DATA_ROOT/data/stage6-v3-proto
    TAG=rerun1                                    # a new folder under $P; the recorded replay is $P/28be32d
    R() { python scripts/stage6_v3_proto_replay.py --tag "$TAG" --earlier 28be32d "$@"; }
    # public inputs only, no registry: each draw's swaps and ladders, then the scale check's factored CVEs
    R build --bundle export && R select --bundle export
    R build --bundle export-extra && R select --bundle export-extra
    R scale-build && R scale-select --workers 3 && R scale-table
    python scripts/stage6_v3_proto_checks.py scale --tag "$TAG"        # the detailed scale report
    # with private_evaluation/ holding the registry that scored the bundle: the main study's registry for export
    R predict --bundle export && R score --bundle export && R diffs --bundle export && R compare --bundle export
    # the same four with --bundle export-extra, with the extension's registry; then the tables and a monotonicity check
    R table
    python scripts/stage6_v3_proto_checks.py monotone --tag "$TAG" --base 28be32d

The recorded run pointed `private_evaluation/` at each bundle's registry in turn, and restored it afterwards (`$P/run-predict-score-final.sh`).
Every output goes under `$P/<TAG>/`, never into a bundle, a schedule's folder or a registry.
`build`, `select`, `scale-build` and `scale-select` write each record once, so a restart resumes; `predict` and `score` refuse to run twice.
The reporting commands (`diffs`, `compare`, `table`, `scale-table`) and the checks' `monotone` and `scale` rewrite their outputs on each run.
The outputs are:
- `swaps/<schedule>/<draw>/`: each draw's compiled swaps and its ladders' selections (`ladders.json`);
- `<bundle>/predictions.jsonl` and `predict.json`: the new arms' predictions on the recorded cases;
- `<bundle>/scored/`: a copy of the bundle with the new arms and selections, the scorer's `report.md`, and the `numbers.json` from which step 11 makes the replay table;
- `<bundle>/diffs.json` and `compare-<earlier>.json`: cases where the scoped slot differs from the union or the built-in rule, and cases where the scoped slot, the union or the method changed since the earlier replay;
- `scale/swaps/` and `scale_v2.md` (`scale-table`): the ladders' selections and pair-test verdicts on the scale check's 32 factored CVEs; `scale/scale_report.md` and `.json` (the checks' `scale`): per CVE and fit, the all-entries rung, each ladder's selection and QLCoder's pair-test verdicts;
- `v2_tables.md`: the per-draw and pooled tables; `monotone.json`: each new arm's raw verdicts and each ladder's selection against the base's.

The checks against the recorded replay in `$P/28be32d/` are:
- `compare`: the arms' verdicts, the verified pairs' outcomes and the ladders' selections (`"cases": 0`, `"pairs": 0` and `"selections_changed": {}` in every draw);
- `monotone`: the bound checks over the rerun's own predictions (`louder`, `quieter` and `singleton_differs` empty) and each draw's `changed` list of ladder selections (empty);
- `diff -u -I '^Generated by ' "$P/$TAG/scale_v2.md" "$P/28be32d/scale_v2.md"`: the ladders' selections and the combined pair verdicts; only that line differs when the rerun reads the same first union run as the recorded one (`data/stage6-union-explore/scale/`);
- step 11, in the same shell, so that its `--tag "${TAG:-28be32d}"` reads `$P/$TAG/`: the replay table.

Full agreement also needs the same raw predictions (key for key, with `method`, `method_with_sink` and `operation` equal, nulls included), the same per-draw counts of every arm in both bundles' `numbers.json`, the same per-version results of the scale fits (upstream's result count per arm and reference version, on which the bounds rest), and the same all-entries rungs (the `combined` record of each draw's `extensions.json` and `ladders.json` and of each scale fit's `extensions.json`).
This script compares those four, and only those, and exits 0 only when all agree:

    python3 - "$P/28be32d" "$P/$TAG" <<'EOF'
    import json, sys
    from pathlib import Path
    old, new = map(Path, sys.argv[1:])
    lines = lambda p: [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    def raw(root, b):      # each raw prediction's three verdicts, nulls included
        return {(r["target"], r["draw"], r["arm"], r["case"]): [r.get(k) for k in ("method", "method_with_sink", "operation")]
                for r in lines(root / b / "predictions.jsonl")}
    def counts(root, b):   # each draw's counts per arm, at the method level and at the operation
        draws = json.loads((root / b / "scored" / "numbers.json").read_text())["draws"]
        return {d: {a: [x["method"], x["operation"]] for a, x in v["arms"].items()} for d, v in draws.items()}
    def scale(root):       # each scale fit's upstream result count per arm and reference version
        return {f"{f.parent.parent.name} {f.parent.name}":
                {a: [((t.get(v) or {}).get("upstream") or {}).get("num_results") for v in ("vulnerable", "fixed")]
                 for a, t in json.loads(f.read_text())["tests"].items()}
                for f in sorted((root / "scale" / "swaps").glob("CVE-*/fit*/ladders.json"))}
    def rungs(root):       # each draw's and scale fit's all-entries rung: members, entries' outcomes, the set's check
        return {str(f.relative_to(root)): json.loads(f.read_text()).get("combined") for pattern in
                ("swaps/*/*/extensions.json", "swaps/*/*/ladders.json", "scale/swaps/CVE-*/fit*/extensions.json")
                for f in sorted(root.glob(pattern))}
    bad = [f"{b}: {name} differ" for b in ("export", "export-extra")
           for name, f in (("raw predictions", raw), ("per-draw counts", counts)) if f(old, b) != f(new, b)]
    bad += [f"{name} differ" for name, f in (("scale per-version results", scale), ("rungs", rungs)) if f(old) != f(new)]
    print("\n".join(bad) or "the same raw predictions, per-draw counts, scale per-version results and rungs")
    sys.exit(1 if bad else 0)
    EOF

Full agreement of a same-method replay is all of these passing: `compare`, `monotone`, the `scale_v2.md` diff, step 11's replay table and this script.
Each of these checks reads a rerun's outputs on the data root; without a rerun, the recorded tables `results/v2_tables_28be32d.md` and `results/scale_v2_28be32d.md` can be compared with the report.
The recorded `scale_v2.md` names eight columns, but each row has ten cells: the CVE, the fit, the selected arm and its pair verdict for `v2`, `v2_top1` and `gated_builtin`, then the pair verdicts of `scoped_union`, `scoped_union_top1`, `union`, `builtin` and `original`; `scale/scale_report.md` shows the individual arms.
The report's two bounds, that no scoped slot alerts less than the union or more than the built-in rule, were checked on all 897 case-levels and on both reference versions of the 64 scale fits.
A scratch script made that check, `scripts/extra_checks.py` (`python3 -I scripts/extra_checks.py TAG BASE OUT_DIR`, into `extra_checks.json`; the recorded result is `results/extra_checks_28be32d.json`); it reads the replay's predictions and scale reports on the data root, and no label.

**The criterion on development cohorts.** The report also applies the fresh test's success criterion, post hoc, to ten three-target cohorts of the five first-round CVEs with a verified pair, under both readings of the empty slot in the criterion's condition 3 (`installed` and `factoring`, as in step 10).
The vendored `scripts/criterion_sensitivity.py` made that table from the replay's two scored bundles, with `--two-hosts`, since the replay has a QLCoder synthesis per fit:

    python scripts/criterion_sensitivity.py inputs 28be32d    # one bundle and one registry, combined from both bundles'
    python scripts/criterion_sensitivity.py check 28be32d     # the combined inputs load exactly as each bundle was scored
    python scripts/criterion_sensitivity.py run 28be32d       # lwt.fresh_criterion on each cohort, under both readings
    python scripts/criterion_sensitivity.py table 28be32d     # table.md and table.json

These recorded commands wrote `$LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/` (`results/criterion_sensitivity_28be32d.md`) in about 12 minutes, with no model call and no CodeQL.
The argument names the replay, so a rerun names its own (`rerun1` above): `inputs` refuses an existing folder, while `table` rewrites its two files.
The driver reads the held-out labels from the two registries at fixed paths, `~/repo/lwt-s6-launch/private_evaluation` and `~/repo/lwt-s6-extra/private_evaluation` (copies of `labels/main-study/` and `labels/extension/`), and it runs only from this checkout's `scripts/`.
`run` links the combined registry in place of this checkout's `private_evaluation/`, and restores it afterwards.
`table` also looks up in git history the merge commit that the runs' code descends from; this release has no such history, so `table` stops before writing.
`inputs`, `check` and `run` need no history.

## 10. Extend-then-verify: the fresh test

Reproduces: the fresh test, which scores the frozen method on fresh CVEs under a success criterion fixed before any fresh prediction.
Requires:
- the fresh CVEs' setup, which called models:
  - each subject prepared by `scripts/prepare_subject.py --no-subjects-csv --db-timeout=3600` with step 7's Maven mirror (QTIWorks with `--unresolved-ok`);
  - one QLCoder host per CVE, a Claude Sonnet 5.5 run of the replication's runner (`python scripts/replicate.py --models claude-code:claude-sonnet-5-5 --claude 3 --codex 0 --stage fresh-v2-target --out "$LWT_DATA_ROOT/data/fresh-v2/qlcoder_runs.jsonl" CVE ...`), 4 to 6 minutes each;
  - the factoring of each host, one Sonnet 5.5 window of about five minutes (`python scripts/fresh_host.py factor --cve CVE --wait`);
  - a label chain per CVE (`python -m lwt.stage6_labels run --cve CVE`): Claude Opus 5.5 writes the variant specifications, and gpt-6.2-astra and claude-opus-5-5 check the labels blind; the five chains ended 30 minutes to 3 hours 40 minutes after their launch;
- the frozen library fits under `$D/library/main`;
- after the label cutoff, the fresh test's registry, `labels/fresh/`, in place of `private_evaluation/`;
- CodeQL: the draws took 50 minutes, and the commands after the cutoff 4 hours 30 minutes, most of it in `predict`.

The module docstring of `scripts/fresh_host.py` documents the sequence and the log each command appended to under `$F`; the commands below are that sequence as it ran.
The draws read public inputs only.
After the cutoff, commands 1, 2 and 5 to 8 read the fresh labels, command 4 the operator's dispositions and command 9 only public records; none calls a model.

    D=$LWT_DATA_ROOT/data/stage6
    F=$LWT_DATA_ROOT/data/fresh-v2
    # after the method's freeze and before the label cutoff: the draws of the queue and of each prepared reserve
    setsid --wait python scripts/fresh_host.py draws > "$F/draws.log" 2>&1 < /dev/null
    for R in fresh-v2-reserve-1 fresh-v2-reserve-2; do
        setsid --wait python scripts/fresh_host.py draws --name $R > "$F/draws-$R.log" 2>&1 < /dev/null
    done
    # after the label cutoff, 25 Nov 22:00 SGT, with the fresh test's registry in private_evaluation/
    C="--cve CVE-2022-4583 --cve CVE-2022-21675 --cve CVE-2022-39367 --cve CVE-2025-14311 --cve CVE-2026-23907"
    # 1. the label decisions, after a one-time backup of the shared final record
    python -m lwt.stage6_labels status $C                                  # every chain has ended
    python -m lwt.stage6_labels agreement $C
    python -m lwt.stage6_labels drops $C                                   # -> private_evaluation/<CVE>.drops.csv
    python -m lwt.stage6_labels disposition $C --show-disagreements
    B="$D/labels/final.before-fresh.json"; [ -e "$B" ] || cp -p "$D/labels/final.json" "$B"
    [ -e "$B" ] && python -m lwt.stage6_labels disposition $C --final      # -> $D/labels/final.json
    # 2. each CVE's verified pairs; 3. the operator writes each CVE's disposition into $F/dispositions.json
    python scripts/fresh_host.py pairs $C
    # 4. the criterion's export, the cohort that the reserve rule admits; then the supplementary export
    python scripts/fresh_host.py bundle --out "$F/export" --dispositions "$F/dispositions.json"
    python scripts/fresh_host.py bundle --out "$F/export-supplementary" --dispositions "$F/dispositions.json" --supplementary
    # 5. per export, the freeze check, then the predictions
    for X in export export-supplementary; do
        python scripts/fresh_host.py freeze-check --bundle "$F/$X" && setsid --wait python -m lwt.stage6_target predict --bundle "$F/$X"
    done
    # 6. the scorer on each export (the supplementary one titled "Fresh test, supplementary CVEs (D-090)")
    python -m lwt.stage6_scoring report "$F/export/draws.jsonl" "$F/export/predictions.jsonl" --out "$F/export/report.md" \
        --schedule "$F/export/targets.json" --decisions "$F/export/decisions.json" \
        --level method --twin-rule named_edit --statuses accepted --title "Fresh test scores (D-085)"
    # 7. standard CodeQL on each export's cases, beside QLCoder's query and no comparator of the criterion
    setsid --wait python -m lwt.stage6_scoring standard --bundle "$F/export" --out "$F/standard" \
        --statuses accepted --twin-rule named_edit
    setsid --wait python -m lwt.stage6_scoring standard --bundle "$F/export-supplementary" --out "$F/standard-supplementary" \
        --statuses accepted --twin-rule named_edit
    # 8. the criterion on the criterion's export: the installed-slot reading (primary), then the factoring reading
    for E in installed factoring; do
        python -m lwt.fresh_criterion "$F/export/draws.jsonl" "$F/export/predictions.jsonl" --schedule "$F/export/targets.json" \
            --dispositions "$F/dispositions.json" --empty-slot $E --out "$F/criterion-$E"
    done
    # 9. the method's added cost per CVE, from public records only
    python scripts/fresh_host.py cost --out "$F/cost"

The draws go to the schedules `fresh-v2`, `fresh-v2-reserve-1` and `fresh-v2-reserve-2` under `$D`, each record written once, so a restart resumes.
The criterion's export, `$F/export`, holds jLEMS, Bytecode Viewer and JMRI; JMRI takes the place of QTIWorks, which has no verified pair.
The supplementary export, `$F/export-supplementary`, holds JMRI and PDFBox; the criterion never reads it.
The other outputs are each export's `report.md` and `decisions.json`, `$F/standard*/standard.json` and `standard.md`, `$F/criterion-installed/` and `$F/criterion-factoring/` (`criterion.json`, `criterion.md`), and `$F/cost/` (`cost.json`, `cost.md`).
The scorer, `standard` and the criterion never write over an existing output, but `--final` writes the shared `$D/labels/final.json`, as in step 7.
So a rerun that should keep the recorded results uses other output folders, and backs up that record first.

Without CodeQL, the scorer and the criterion can be replayed from the recorded exports, with the fresh test's registry in `private_evaluation/`.
`criterion.json` may differ only in `at`, `code` and `command`, which record the run itself.

    S=$(mktemp -d)
    python -m lwt.stage6_scoring report "$F/export/draws.jsonl" "$F/export/predictions.jsonl" --out "$S/report.md" \
        --schedule "$F/export/targets.json" --decisions "$S/decisions.json" \
        --level method --twin-rule named_edit --statuses accepted --title "Fresh test scores (D-085)"
    for E in installed factoring; do
        python -m lwt.fresh_criterion "$F/export/draws.jsonl" "$F/export/predictions.jsonl" --schedule "$F/export/targets.json" \
            --dispositions "$F/dispositions.json" --empty-slot $E --out "$S/criterion-$E"
    done
    # an exact replay: the chain prints only "exact replay" and exits 0
    same='import json, sys; a, b = ({k: v for k, v in json.load(open(p)).items() if k not in ("at", "code", "command")} for p in sys.argv[1:]); sys.exit(f"{sys.argv[1]} differs from {sys.argv[2]}" if a != b else 0)'
    diff -u -I '^Generated by ' "$S/report.md" "$F/export/report.md" &&
    cmp "$S/decisions.json" "$F/export/decisions.json" &&
    python3 -c "$same" "$S/criterion-installed/criterion.json" "$F/criterion-installed/criterion.json" &&
    python3 -c "$same" "$S/criterion-factoring/criterion.json" "$F/criterion-factoring/criterion.json" &&
    echo "exact replay"

## 11. Extend-then-verify: the fresh numbers and the extension's two tables

Reproduces: the fresh test's counts per setting, CVE and fit, and the extension's two tables, the replay table (`tab_extend_replay.tex`) and the fresh-test table (`tab_extend_fresh.tex`); no model and no CodeQL.
Requires: for the two table generators, the replay's `numbers.json` (step 9), the fresh counts and both criterion runs (step 10), all on the data root.
Regenerating the counts with `scripts/fresh_tables.py` also needs the fresh exports and the registry that scored them, `labels/fresh/`.
`fresh_tables.py` took about four minutes per export, and each generator takes seconds.

`scripts/fresh_tables.py` counts each setting's results per CVE and fit with the scorer's own functions, in its primary view (method level, CVE label, named-edit twin rule, accepted labels).
It checks every number it shares with the scorer's `report.md`, and stops on any mismatch before writing anything; on the recorded exports, all 587 checks on the criterion's export and all 392 on the supplementary one passed.
The two generators read only counts, pair identifiers and the criterion's outputs; `results/tables/README.md` gives their provenance and that of the tables they made.
Each route below sets itself up, so that it can run alone, and writes into a new folder of its own.
The first needs no registry:

    F=$LWT_DATA_ROOT/data/fresh-v2 &&             # where the fresh test's outputs are, as in step 10
    T=$(mktemp -d) &&                             # a new folder for this route's tables
    # the fresh table from the recorded counts and both criterion runs; the replay table from step 9's replay, its TAG
    # if set, else the recorded one; then each against its copy in results/tables/, skipping the % comment lines
    python3 -I results/tables/make_fresh_table.py --numbers "$F/fresh-tables/export/fresh_numbers.json" \
        --installed "$F/criterion-installed/criterion.json" --factoring "$F/criterion-factoring/criterion.json" \
        --out "$T/tab_extend_fresh.tex" &&
    python3 -I results/tables/make_extend_table.py --tag "${TAG:-28be32d}" --root "$LWT_DATA_ROOT/data/stage6-v3-proto" \
        --out "$T/tab_extend_replay.tex" &&
    diff -I '^%' "$T/tab_extend_fresh.tex" results/tables/tab_extend_fresh.tex &&
    diff -I '^%' "$T/tab_extend_replay.tex" results/tables/tab_extend_replay.tex && echo "same tables"

The second regenerates the counts with the registry, then makes the fresh table from them into a file of its own; each command runs only if the one before it succeeded:

    F=$LWT_DATA_ROOT/data/fresh-v2 &&             # where the fresh test's outputs are, as in step 10
    T=$(mktemp -d) &&                             # a new folder for this route's counts and table
    REG=$(mktemp -d) && ln -s "$PWD/labels/fresh" "$REG/private_evaluation" &&   # a stand-in checkout around the fresh registry
    python scripts/fresh_tables.py "$F/export" --registry "$REG" --out "$T/numbers" &&
    python scripts/fresh_tables.py "$F/export-supplementary" --registry "$REG" --out "$T/numbers-supplementary" &&
    python3 -I results/tables/make_fresh_table.py --numbers "$T/numbers/fresh_numbers.json" \
        --installed "$F/criterion-installed/criterion.json" --factoring "$F/criterion-factoring/criterion.json" \
        --out "$T/tab_extend_fresh.regenerated.tex" &&
    diff -I '^%' "$T/tab_extend_fresh.regenerated.tex" results/tables/tab_extend_fresh.tex && echo "same fresh table"

`fresh_tables.py` writes `fresh_numbers.json` and `fresh_numbers.md` into a new folder.
The recorded ones are under `$F/fresh-tables/export/` and `$F/fresh-tables/export-supplementary/`; `results/` keeps their Markdown as `fresh_numbers_criterion_export.md` and `fresh_numbers_supplementary_export.md`.
Each generator's header comment names each input with its SHA-256 prefix; the comment lines are the only ones that may differ.
After step 9 in the same shell, `TAG` names the rerun, so the comparison checks the rerun's replay table; with `TAG` unset, it reads the recorded replay.
Without `--out`, each generator writes over its copy in `results/tables/`, which `git diff` then shows.

## Where each result lives

The table "Where each table and figure comes from" in `README.md` maps each of the report's tables and figures to its summaries in `results/` and to the step above that makes them.
The records behind those summaries, most of which the README does not name, are these; `$D` is `$LWT_DATA_ROOT/data/stage6` and `$F` is `$LWT_DATA_ROOT/data/fresh-v2`, both on the unpublished data root.

| Result | Records |
|---|---|
| Replication of QLCoder | `reports/replication/results.md`, `reports/condition_s.csv` |
| Studies and their agent calls | the ledger (`$LWT_DATA_ROOT/ledger/usage.sqlite3`), through `scripts/usage_table.py`; `reports/stage6/gpt_checker_usage.csv` |
| Development variants | `reports/protocol_a/replication_queries.md` and the other records in `reports/protocol_a/`; `results/tables/tab_rq1_variants.tex` |
| Library fits | `reports/stage6/library.md`, `reports/stage6/library/main/`; `results/tables/tab_library.tex` |
| Held-out tests: the main study and all six labelled targets | `$D/export/`, `$D/export-extra/` and their standard-query folders, `$D/export-standard/` and `$D/export-extra-standard/`; `results/tables/tab_heldout_pairs.tex` |
| Scale check | `reports/stage6/scale_check.csv` |
| Costs | the ledger, `$D/export/assembly.json`, the library batch; `results/tables/tab_costs.tex` |
| Replay of the revised method | `$LWT_DATA_ROOT/data/stage6-v3-proto/28be32d/`: each bundle's `scored/numbers.json`, `v2_tables.md`, `scale_v2.md`, `monotone.json`, `extra_checks.json`; `results/tables/tab_extend_replay.tex` |
| The criterion's two readings on development cohorts | `$LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/table.md` |
| Fresh test and its criterion | `$F/export/`, `$F/criterion-installed/`, `$F/criterion-factoring/`, `$F/fresh-tables/export/`; `results/tables/tab_extend_fresh.tex` |
| Supplementary fresh results, standard CodeQL and cost | `$F/export-supplementary/`, `$F/fresh-tables/export-supplementary/`, `$F/standard/`, `$F/standard-supplementary/`, `$F/cost/` |
