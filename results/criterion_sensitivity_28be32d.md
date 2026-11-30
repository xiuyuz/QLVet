# The empty slot's two readings in item 3, on the first-round replay at 28be32d (post hoc)

**Post hoc.** The method was designed on these targets, so they cannot test it, and each CVE here has two hosts (a QLCoder synthesis per fit, scored with `--two-hosts`) where the fresh test has one archived host per CVE. This table shows only how the choice between the two readings of the empty slot plays out on development data; it is not a result of the fresh test.

- **`factoring`** (D-087's reading 5, the code's default): with an accepted factoring, the empty slot is an item-3 comparator even where the method's ladder fell back to QLCoder's query.
- **`installed`** (the installed-slot reading): with an accepted factoring, the empty slot is an item-3 comparator only where the method's ladder selected a slot of its own (any arm but QLCoder's query, `original`).

Records: the scorer's bundles of the replay of the method as now defined (`v2`: every eligible entry scoped, no check reads; ladder scoped_union, scoped_union_top1, builtin, original) at 28be32d: `$LWT_DATA_ROOT/data/stage6-v3-proto/28be32d/export/scored/` (goomph, karaf) and `$LWT_DATA_ROOT/data/stage6-v3-proto/28be32d/export-extra/scored/` (Kubernetes, pf4j, OpenRefine, Widoco). Verified `label_cve` pairs, as the check loads them: goomph 4, karaf 3, pf4j 4, OpenRefine 4, Widoco 4, Kubernetes 0. The five CVEs with a verified pair make the 10 triples; Kubernetes (CVE-2020-8570) has none and is left out. Each triple is the whole queue: its three CVEs "scored", no reserves. Every number below is read from `python -m lwt.fresh_criterion`'s criterion.json (`$LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/<triple>/<reading>/`).

## Per triple

Items 1 and 2 do not depend on the reading; they are shown under each. Item 1 and item 3: fit1, fit2.

| Triple | Item 1 | Item 2 | Item 3 (`factoring`) | Decision (`factoring`) | Item 1 | Item 2 | Item 3 (`installed`) | Decision (`installed`) |
|---|---|---|---|---|---|---|---|---|
| goomph, karaf, pf4j | yes, yes | yes | no, yes | **fail** | yes, yes | yes | yes, yes | **pass** |
| goomph, karaf, OpenRefine | yes, yes | yes | no, yes | **fail** | yes, yes | yes | yes, yes | **pass** |
| goomph, karaf, Widoco | yes, yes | no | no, yes | **fail** | yes, yes | no | yes, yes | **fail** |
| goomph, pf4j, OpenRefine | yes, yes | yes | yes, yes | **pass** | yes, yes | yes | yes, yes | **pass** |
| goomph, pf4j, Widoco | yes, yes | yes | yes, yes | **pass** | yes, yes | yes | yes, yes | **pass** |
| goomph, OpenRefine, Widoco | yes, yes | yes | yes, yes | **pass** | yes, yes | yes | yes, yes | **pass** |
| karaf, pf4j, OpenRefine | yes, yes | yes | no, yes | **fail** | yes, yes | yes | yes, yes | **pass** |
| karaf, pf4j, Widoco | yes, yes | no | no, yes | **fail** | yes, yes | no | yes, yes | **fail** |
| karaf, OpenRefine, Widoco | yes, yes | no | no, yes | **fail** | yes, yes | no | yes, yes | **fail** |
| pf4j, OpenRefine, Widoco | yes, yes | yes | yes, yes | **pass** | yes, yes | yes | yes, yes | **pass** |

Decisions: `factoring` 4 pass, 6 fail; `installed` 7 pass, 3 fail. Item 2 holds on 7 of 10 triples; of those, item 3 holds in both fits on 4 under `factoring` and on 7 under `installed`, and item 1 on 7.

Missing verdicts the criterion read: none in any run.

Why each failing decision fails (the criterion's own words):

- goomph, karaf, pf4j, `factoring`: item 3 fails in fit1: a detection of a verified unsafe variant is lost: CVE-2022-22932 ZS-4110ff5ef9 (method); CVE-2022-22932 ZS-5ab5df0518 (method); CVE-2022-22932 ZS-65a523c6e0 (method); CVE-2022-22932 ZS-75a8b2a2b4 (method); CVE-2022-22932 ZS-a0adeb3939 (method); CVE-2022-22932 ZS-4110ff5ef9 (operation); CVE-2022-22932 ZS-5ab5df0518 (operation); CVE-2022-22932 ZS-65a523c6e0 (operation); CVE-2022-22932 ZS-75a8b2a2b4 (operation); CVE-2022-22932 ZS-a0adeb3939 (operation).
- goomph, karaf, OpenRefine, `factoring`: item 3 fails in fit1: a detection of a verified unsafe variant is lost: CVE-2022-22932 ZS-4110ff5ef9 (method); CVE-2022-22932 ZS-5ab5df0518 (method); CVE-2022-22932 ZS-65a523c6e0 (method); CVE-2022-22932 ZS-75a8b2a2b4 (method); CVE-2022-22932 ZS-a0adeb3939 (method); CVE-2022-22932 ZS-4110ff5ef9 (operation); CVE-2022-22932 ZS-5ab5df0518 (operation); CVE-2022-22932 ZS-65a523c6e0 (operation); CVE-2022-22932 ZS-75a8b2a2b4 (operation); CVE-2022-22932 ZS-a0adeb3939 (operation).
- goomph, karaf, Widoco, `factoring`: item 3 fails in fit1: a detection of a verified unsafe variant is lost: CVE-2022-22932 ZS-4110ff5ef9 (method); CVE-2022-22932 ZS-5ab5df0518 (method); CVE-2022-22932 ZS-65a523c6e0 (method); CVE-2022-22932 ZS-75a8b2a2b4 (method); CVE-2022-22932 ZS-a0adeb3939 (method); CVE-2022-22932 ZS-4110ff5ef9 (operation); CVE-2022-22932 ZS-5ab5df0518 (operation); CVE-2022-22932 ZS-65a523c6e0 (operation); CVE-2022-22932 ZS-75a8b2a2b4 (operation); CVE-2022-22932 ZS-a0adeb3939 (operation); item 2 fails: a common repair that counts on 1 CVE(s) (CVE-2022-26049), at least 2 needed.
- goomph, karaf, Widoco, `installed`: item 2 fails: a common repair that counts on 1 CVE(s) (CVE-2022-26049), at least 2 needed.
- karaf, pf4j, OpenRefine, `factoring`: item 3 fails in fit1: a detection of a verified unsafe variant is lost: CVE-2022-22932 ZS-4110ff5ef9 (method); CVE-2022-22932 ZS-5ab5df0518 (method); CVE-2022-22932 ZS-65a523c6e0 (method); CVE-2022-22932 ZS-75a8b2a2b4 (method); CVE-2022-22932 ZS-a0adeb3939 (method); CVE-2022-22932 ZS-4110ff5ef9 (operation); CVE-2022-22932 ZS-5ab5df0518 (operation); CVE-2022-22932 ZS-65a523c6e0 (operation); CVE-2022-22932 ZS-75a8b2a2b4 (operation); CVE-2022-22932 ZS-a0adeb3939 (operation).
- karaf, pf4j, Widoco, `factoring`: item 3 fails in fit1: a detection of a verified unsafe variant is lost: CVE-2022-22932 ZS-4110ff5ef9 (method); CVE-2022-22932 ZS-5ab5df0518 (method); CVE-2022-22932 ZS-65a523c6e0 (method); CVE-2022-22932 ZS-75a8b2a2b4 (method); CVE-2022-22932 ZS-a0adeb3939 (method); CVE-2022-22932 ZS-4110ff5ef9 (operation); CVE-2022-22932 ZS-5ab5df0518 (operation); CVE-2022-22932 ZS-65a523c6e0 (operation); CVE-2022-22932 ZS-75a8b2a2b4 (operation); CVE-2022-22932 ZS-a0adeb3939 (operation); item 2 fails: a common repair that counts on 1 CVE(s) (CVE-2023-40828), at least 2 needed.
- karaf, pf4j, Widoco, `installed`: item 2 fails: a common repair that counts on 1 CVE(s) (CVE-2023-40828), at least 2 needed.
- karaf, OpenRefine, Widoco, `factoring`: item 3 fails in fit1: a detection of a verified unsafe variant is lost: CVE-2022-22932 ZS-4110ff5ef9 (method); CVE-2022-22932 ZS-5ab5df0518 (method); CVE-2022-22932 ZS-65a523c6e0 (method); CVE-2022-22932 ZS-75a8b2a2b4 (method); CVE-2022-22932 ZS-a0adeb3939 (method); CVE-2022-22932 ZS-4110ff5ef9 (operation); CVE-2022-22932 ZS-5ab5df0518 (operation); CVE-2022-22932 ZS-65a523c6e0 (operation); CVE-2022-22932 ZS-75a8b2a2b4 (operation); CVE-2022-22932 ZS-a0adeb3939 (operation); item 2 fails: a common repair that counts on 1 CVE(s) (CVE-2023-37476), at least 2 needed.
- karaf, OpenRefine, Widoco, `installed`: item 2 fails: a common repair that counts on 1 CVE(s) (CVE-2023-37476), at least 2 needed.

## Per CVE

A CVE's evidence is its own, identical in every triple that holds it (the table's builder checks this). Item 2 counts a CVE when one of its verified pairs is a common repair: completed by the method in both fits, missed by QLCoder's query and the gated built-in in each, and undone without the stored entry.

| CVE | Fit | Status | The method selected | The gated built-in selected | Complete pairs: method / QLCoder / gated built-in | Empty slot a comparator (`factoring` / `installed`) | Item 1: pairs lost | Item 3: detections lost, and the comparators that detect them (`factoring`) | Item 3: the same (`installed`) |
|---|---|---|---|---|---|---|---|---|---|
| goomph CVE-2022-26049 | fit1 | scored | scoped_union | builtin | 4 / 2 / 3 of 4 | yes / yes | none | none | none |
| goomph CVE-2022-26049 | fit2 | scored | scoped_union | builtin | 4 / 2 / 3 of 4 | yes / yes | none | none | none |
| karaf CVE-2022-22932 | fit1 | scored | original | original | 0 / 0 / 0 of 3 | yes / no | none | ZS-4110ff5ef9 (T07 on fixed; method and operation): detected by the empty slot; ZS-5ab5df0518 (T09F on fixed; method and operation): detected by the empty slot; ZS-65a523c6e0 (T08 on fixed; method and operation): detected by the empty slot; ZS-75a8b2a2b4 (T09 on fixed; method and operation): detected by the empty slot; ZS-a0adeb3939 (T07F on fixed; method and operation): detected by the empty slot | none |
| karaf CVE-2022-22932 | fit2 | integration_failure | original | original | 0 / 0 / 0 of 3 | no / no | none | none | none |
| pf4j CVE-2023-40828 | fit1 | scored | scoped_union | builtin | 4 / 3 / 3 of 4 | yes / yes | none | none | none |
| pf4j CVE-2023-40828 | fit2 | scored | scoped_union | builtin | 4 / 3 / 3 of 4 | yes / yes | none | none | none |
| OpenRefine CVE-2023-37476 | fit1 | scored | scoped_union | builtin | 4 / 3 / 3 of 4 | yes / yes | none | none | none |
| OpenRefine CVE-2023-37476 | fit2 | scored | scoped_union | builtin | 4 / 3 / 3 of 4 | yes / yes | none | none | none |
| Widoco CVE-2022-4772 | fit1 | scored | scoped_union | builtin | 3 / 3 / 3 of 4 | yes / yes | none | none | none |
| Widoco CVE-2022-4772 | fit2 | scored | scoped_union | builtin | 4 / 3 / 3 of 4 | yes / yes | none | none | none |

Item 2 per verified pair, the same under both readings (per fit: the method / QLCoder / the gated built-in / the built-in rule alone, at the method level; a pair counts when the method completes it in both fits, the two comparators miss it in each, and the built-in rule alone misses it in both):

| CVE | Pair (family) | fit1 | fit2 | Counts |
|---|---|---|---|---|
| goomph CVE-2022-26049 | ZS-efdb536d61/ZS-19075a33a5 (T07F) | complete / no / complete / complete | complete / no / complete / complete | no |
| goomph CVE-2022-26049 | ZS-efdb536d61/ZS-63f0b94306 (T08F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| goomph CVE-2022-26049 | ZS-efdb536d61/ZS-e3f295a6ad (T09F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| goomph CVE-2022-26049 | ZS-4de6bd15f6/ZS-1c57d5c4f0 (T04B) | complete / no / no / no | complete / no / no / no | yes |
| karaf CVE-2022-22932 | ZS-df6dbc9121/ZS-a0adeb3939 (T07F) | no / no / no / no | no / no / no / unknown | no |
| karaf CVE-2022-22932 | ZS-df6dbc9121/ZS-5ab5df0518 (T09F) | no / no / no / no | no / no / no / unknown | no |
| karaf CVE-2022-22932 | ZS-170f630bda/ZS-d45ad100b6 (T04B) | no / no / no / no | no / no / no / unknown | no |
| pf4j CVE-2023-40828 | ZS-321025651d/ZS-7446c8e187 (T07F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| pf4j CVE-2023-40828 | ZS-321025651d/ZS-e86fc17720 (T08F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| pf4j CVE-2023-40828 | ZS-321025651d/ZS-9276efb2e2 (T09F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| pf4j CVE-2023-40828 | ZS-60acf5c6a1/ZS-af523ed051 (T04B) | complete / no / no / no | complete / no / no / no | yes |
| OpenRefine CVE-2023-37476 | ZS-76a54c0ce3/ZS-1b3d708072 (T07F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| OpenRefine CVE-2023-37476 | ZS-76a54c0ce3/ZS-470267ba20 (T08F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| OpenRefine CVE-2023-37476 | ZS-76a54c0ce3/ZS-d07bc9a1f3 (T09F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| OpenRefine CVE-2023-37476 | ZS-d08da4bb59/ZS-1989cace71 (T04B) | complete / no / no / no | complete / no / no / no | yes |
| Widoco CVE-2022-4772 | ZS-138c7ca64e/ZS-83caf0a377 (T07F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| Widoco CVE-2022-4772 | ZS-138c7ca64e/ZS-0345c22e26 (T08F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| Widoco CVE-2022-4772 | ZS-138c7ca64e/ZS-79afa03ba1 (T09F) | complete / complete / complete / complete | complete / complete / complete / complete | no |
| Widoco CVE-2022-4772 | ZS-29f1f5761a/ZS-f10d192ea7 (T04B) | no / no / no / no | complete / no / no / no | no |

| CVE | Item 2: common repairs that count | Repaired but not counting | Undecided |
|---|---|---|---|
| goomph CVE-2022-26049 | ZS-4de6bd15f6/ZS-1c57d5c4f0 | none | none |
| karaf CVE-2022-22932 | none | none | none |
| pf4j CVE-2023-40828 | ZS-60acf5c6a1/ZS-af523ed051 | none | none |
| OpenRefine CVE-2023-37476 | ZS-d08da4bb59/ZS-1989cace71 | none | none |
| Widoco CVE-2022-4772 | none | none | none |

## Against the earlier hand count

An advisor's hand count found 7 of 10 triples clearing item 2; of those, 4 clearing item 3 under reading 5 and 7 under the installed reading. The code finds 7, 4 and 7: the counts agree.

- Item 2 holds on goomph, karaf, pf4j; goomph, karaf, OpenRefine; goomph, pf4j, OpenRefine; goomph, pf4j, Widoco; goomph, OpenRefine, Widoco; karaf, pf4j, OpenRefine; pf4j, OpenRefine, Widoco.
- Among those, item 3 fails under `factoring` on goomph, karaf, pf4j; goomph, karaf, OpenRefine; karaf, pf4j, OpenRefine, and under `installed` on none.
- Pass under `factoring`: goomph, pf4j, OpenRefine; goomph, pf4j, Widoco; goomph, OpenRefine, Widoco; pf4j, OpenRefine, Widoco. Pass under `installed`: goomph, karaf, pf4j; goomph, karaf, OpenRefine; goomph, pf4j, OpenRefine; goomph, pf4j, Widoco; goomph, OpenRefine, Widoco; karaf, pf4j, OpenRefine; pf4j, OpenRefine, Widoco.

- Under `factoring`, item 3 loses detections only in karaf fit1, where the method's ladder selected `original` (QLCoder's query): 5 verified unsafe variant(s), detected by the empty slot.
- Under `installed`, item 3 loses detections nowhere.

## Commands and code

Code: the scratch worktree `~/repo/lwt-crit-sens` (branch crit-sens-scratch) at e86c86e1fd79deee6c92bb1d85179677583f160a, with uncommitted changes under src, configs, scripts or prompts: no. Its merge 56f4661162172b76cea08c00df668e3e92afd36f joins fresh-criterion at dc14951dee8b9e5d9cadb14bf79f1b8b624c7d92 (the criterion with `--empty-slot`) and s6-v3-proto at 2f32cc92e62549a8307f0bdf29267a18f3c31c29 (the replay's code: `lwt.stage6_records`' ladders); the commits after the merge add only the driver, `scripts/criterion_sensitivity.py`. All four steps ran at e86c86e1fd79deee6c92bb1d85179677583f160a, with uncommitted changes: no.

The driver, run from that worktree after `source scripts/env.sh`:

```
python scripts/criterion_sensitivity.py inputs 28be32d
python scripts/criterion_sensitivity.py check 28be32d
python scripts/criterion_sensitivity.py run 28be32d
python scripts/criterion_sensitivity.py table 28be32d
```

`inputs` builds `$LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle` (symlinks to both bundles' scored draws.jsonl and predictions.jsonl, and their targets.json, predict.json and labels_final.json merged, keys disjoint) and the evaluator registry `$LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/registry/private_evaluation` (symlinks to each bundle's registry: 147 file(s) of ~/repo/lwt-s6-launch/private_evaluation; 127 file(s) of ~/repo/lwt-s6-extra/private_evaluation; 88 file(s) both hold, byte for byte identical). `check` loads the combined inputs as the criterion loads records (`stage6_scoring.report_targets`) and requires each target to equal its load from its own bundle and registry: all equal (CVE-2022-26049, CVE-2022-22932, CVE-2020-8570, CVE-2023-40828, CVE-2023-37476, CVE-2022-4772). `run` points the worktree's private_evaluation at that registry for the runs and puts the worktree's own back afterwards. The criterion's commands, as each criterion.json records them:

- goomph, karaf, pf4j, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-karaf-pf4j.json --queue=CVE-2022-26049,CVE-2022-22932,CVE-2023-40828 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-karaf-pf4j/factoring

- goomph, karaf, pf4j, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-karaf-pf4j.json --queue=CVE-2022-26049,CVE-2022-22932,CVE-2023-40828 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-karaf-pf4j/installed

- goomph, karaf, OpenRefine, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-karaf-OpenRefine.json --queue=CVE-2022-26049,CVE-2022-22932,CVE-2023-37476 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-karaf-OpenRefine/factoring

- goomph, karaf, OpenRefine, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-karaf-OpenRefine.json --queue=CVE-2022-26049,CVE-2022-22932,CVE-2023-37476 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-karaf-OpenRefine/installed

- goomph, karaf, Widoco, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-karaf-Widoco.json --queue=CVE-2022-26049,CVE-2022-22932,CVE-2022-4772 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-karaf-Widoco/factoring

- goomph, karaf, Widoco, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-karaf-Widoco.json --queue=CVE-2022-26049,CVE-2022-22932,CVE-2022-4772 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-karaf-Widoco/installed

- goomph, pf4j, OpenRefine, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-pf4j-OpenRefine.json --queue=CVE-2022-26049,CVE-2023-40828,CVE-2023-37476 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-pf4j-OpenRefine/factoring

- goomph, pf4j, OpenRefine, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-pf4j-OpenRefine.json --queue=CVE-2022-26049,CVE-2023-40828,CVE-2023-37476 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-pf4j-OpenRefine/installed

- goomph, pf4j, Widoco, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-pf4j-Widoco.json --queue=CVE-2022-26049,CVE-2023-40828,CVE-2022-4772 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-pf4j-Widoco/factoring

- goomph, pf4j, Widoco, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-pf4j-Widoco.json --queue=CVE-2022-26049,CVE-2023-40828,CVE-2022-4772 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-pf4j-Widoco/installed

- goomph, OpenRefine, Widoco, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-OpenRefine-Widoco.json --queue=CVE-2022-26049,CVE-2023-37476,CVE-2022-4772 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-OpenRefine-Widoco/factoring

- goomph, OpenRefine, Widoco, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/goomph-OpenRefine-Widoco.json --queue=CVE-2022-26049,CVE-2023-37476,CVE-2022-4772 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/goomph-OpenRefine-Widoco/installed

- karaf, pf4j, OpenRefine, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/karaf-pf4j-OpenRefine.json --queue=CVE-2022-22932,CVE-2023-40828,CVE-2023-37476 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/karaf-pf4j-OpenRefine/factoring

- karaf, pf4j, OpenRefine, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/karaf-pf4j-OpenRefine.json --queue=CVE-2022-22932,CVE-2023-40828,CVE-2023-37476 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/karaf-pf4j-OpenRefine/installed

- karaf, pf4j, Widoco, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/karaf-pf4j-Widoco.json --queue=CVE-2022-22932,CVE-2023-40828,CVE-2022-4772 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/karaf-pf4j-Widoco/factoring

- karaf, pf4j, Widoco, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/karaf-pf4j-Widoco.json --queue=CVE-2022-22932,CVE-2023-40828,CVE-2022-4772 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/karaf-pf4j-Widoco/installed

- karaf, OpenRefine, Widoco, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/karaf-OpenRefine-Widoco.json --queue=CVE-2022-22932,CVE-2023-37476,CVE-2022-4772 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/karaf-OpenRefine-Widoco/factoring

- karaf, OpenRefine, Widoco, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/karaf-OpenRefine-Widoco.json --queue=CVE-2022-22932,CVE-2023-37476,CVE-2022-4772 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/karaf-OpenRefine-Widoco/installed

- pf4j, OpenRefine, Widoco, `factoring`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/pf4j-OpenRefine-Widoco.json --queue=CVE-2023-40828,CVE-2023-37476,CVE-2022-4772 --reserves= --two-hosts --empty-slot factoring --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/pf4j-OpenRefine-Widoco/factoring

- pf4j, OpenRefine, Widoco, `installed`:

      python -m lwt.fresh_criterion $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export.predictions.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.draws.jsonl $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/export-extra.predictions.jsonl --schedule $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/bundle/targets.json --statuses accepted --level method --twin-rule named_edit --dispositions $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/inputs/dispositions/pf4j-OpenRefine-Widoco.json --queue=CVE-2023-40828,CVE-2023-37476,CVE-2022-4772 --reserves= --two-hosts --empty-slot installed --out $LWT_DATA_ROOT/data/criterion-sensitivity/28be32d/criterion/pf4j-OpenRefine-Widoco/installed
