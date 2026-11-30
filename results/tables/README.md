# The study's table generators and their tables

These scripts write the study's tables from its records with the Python standard library alone; none runs a model or CodeQL, and none reads a label file.
The course report, submitted separately, prints none of these tables as they are: its tables and charts were made from copies of several of them, kept in `results/`.

| File | What it writes |
|---|---|
| `make_tables.py` | the main study's tables, `meta.tex` and the six `tab_*.tex` other than `tab_extend_*.tex`, from its scored bundle; `reports/stage6/freeze_manifest.json` records its SHA-256 under `table_generator` |
| `test_make_tables.py` | the generator's 44 tests |
| `make_standard_row.py` | the held-out table regrouped with the two baselines (`tab_heldout_pairs_standard.tex`) |
| `make_targets_table.py` | the pairs completed on each labelled held-out target, main study and extension (`tab_all_targets.tex`) |
| `make_scale_table.py` | the scale check of the pair test (`tab_scale_check.tex`) |
| `make_extend_table.py` | extend-then-verify on the development runs (`tab_extend_replay.tex`), from the replay's `numbers.json` files |
| `make_fresh_table.py` | the fresh test (`tab_extend_fresh.tex`), from the numbers of `scripts/fresh_tables.py` and the criterion's two runs |

Each generated table starts with a comment that names each input with its SHA-256 prefix.
The generators' default inputs name the study's data root, `$LWT_DATA_ROOT`, and their options point them elsewhere; without `--out`, each writes into this folder.
`REPRODUCE.md` gives their commands (steps 3 and 11), and `tests/test_fresh_tables.py` runs `make_fresh_table.py` end to end on a synthetic fresh test when `LWT_FRESH_TABLE_GENERATOR` names it.

The copies here differ from the study's own in one respect: their default inputs no longer name the study machine's paths, but `$LWT_DATA_ROOT` (default `~/qlvet-data`) and `~/repo`. `make_tables.py` therefore no longer matches the SHA-256 that the freeze manifest records for the frozen generator (`ecd07ba3...`); its logic is unchanged.
