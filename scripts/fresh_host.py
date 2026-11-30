"""The fresh test (D-085): one QLCoder host per queued CVE, Stage 6's factoring of it, then D-085's settings with both
fits and the predictions, all through Stage 6's own steps.

The hosts and their factoring (done on 24 Nov; D-085's amendments of 18:00 and 18:25):

    python scripts/replicate.py --models claude-code:claude-sonnet-5-5 --claude 3 --codex 0 \
        --stage fresh-v2-target --out "$LWT_DATA_ROOT/data/fresh-v2/qlcoder_runs.jsonl" CVE ...   # the hosts
    python scripts/fresh_host.py factor --cve CVE [--wait]     # Stage 6's factoring of CVE's host query
    python scripts/fresh_host.py status [--cve CVE ...]        # each CVE's host and factoring (no label is read)

Each queued CVE gets one QLCoder run, made as the benchmark's archived hosts were: the replication's runner
(scripts/replicate.py, D-040) with Claude Sonnet 5.5, under the fresh test's own ledger stage and rows file. Then, per
CVE, under $LWT_DATA_ROOT/data/fresh-v2/<CVE>/, each record written once (`stage6_target._step`):
- `synthesis.json`: what the run left (`stage6_target.query_record`, as Stage 6's synthesis step records it): its
  accepted query, or, when no query passed the pair test, its last compiling query (a labelled rejected diagnostic),
  as the pack frozen when that iteration was evaluated, copied under original/ with its hashes;
- `factoring.json`: Stage 6's factoring step (`stage6_target.factoring`: one window, public inputs only, the CodeQL
  language server only, its startup record checked), with the ledger stage fresh-v2-factor, so its windows never
  count as the main study's. Its whole-pack diff is copied to factoring.diff for the operator.
`factor` holds the CVE's lock (D-047), as Stage 6's lanes do; `--wait` first waits for the host's row.

**D-085's settings, one draw per fit** (`draws`; only once the coordinator has sent the method's freeze hash). The
fresh test has Stage 6 schedules (SCHEDULES), in `$LWT_DATA_ROOT/data/stage6/`, so Stage 6's lanes, freeze check,
read-diff and export read them as they read any (`stage6_target.root`): `fresh-v2`, the queue, and one for each reserve
prepared as insurance (D-085's amendment of 25 Nov 00:53), `fresh-v2-reserve-1` (JMRI) and `fresh-v2-reserve-2`
(PDFBox); SW360, the third reserve, is not prepared. Each available reserve's public draws are built on their own after
the freeze, so a reserve that is not ready or not admitted never holds up another or the queue (review FD-004). Each
schedule.json has Stage 6's format: its CVEs, draw k on fit k of the library's batch main
(`$LWT_DATA_ROOT/data/stage6/library/main/fit1` and `fit2`, checked as Stage 6 checks a scored schedule's fits,
`fit_problems`), no controls, which D-085's settings do not have (`stage6_target.schedule` writes a scored schedule only
with its controls, so this script writes the record itself), each CVE's host and the registered dispositions of the
factoring diffs (DIFF_DISPOSITIONS: the queue's three accepted, D-085's amendment of 18:25; the two reserves' accepted,
its amendment of 25 Nov 01:59). Before Stage 6's lane runs a draw,
`<CVE>-d<k>/` gets, each written once:
- `synthesis.json` and `factoring.json`: the CVE's one host record and its factoring, copied once every query and file
  they name still has its recorded hashes, so both draws score the same QLCoder query (D-087, reading 9) on the same
  factored host; a restart checks the copies against the host's;
- `factoring.read.json`: the operator's registered disposition of the factoring diff, with its source, as
  `stage6_target read-diff` records it (`read_diff`);
- `controls/*.json`: the three end-to-end controls, recorded as skipped, as `--no-controls` records them.
Stage 6's lane (`python -m lwt.stage6_target lane`, one per CVE in parallel, under the CVE's lock) then runs its steps
through `_step`, each record written once, so a restart resumes: `offer.json` (fit k's entries, the target's groups),
`arms.json` (QLCoder's query, the swaps on the factored host and D-085's two), `ladders.json` (the gated built-in and
the method, selected on the public reference pair by QLCoder's pair test) and `manifest.json` (the draw record).
No model is called and no label, spec, variant, twin or checker answer is read.

**The export** (`bundle --dispositions`, after the label decisions): exactly the cohort D-087's reserve rule admits
(reading 12), decided from the operator's dispositions (`admitted`): the queued CVEs that hold places, then each
reserve admitted to a freed place, both draws of each, from its schedule. Then Stage 6's freeze check and records of
each schedule that contributes an admitted CVE (draws.jsonl and targets.json, the scorer's format) and assembly.json,
so that `stage6_target predict` scores the bundle only on final labels and copies their record into it, as it does
Stage 6's assembled export. Its fields are `assemble`'s where they apply: no switch record (D-085 has none), no cut
and no control; it also records the dispositions, the admitted cohort and the CVEs the criterion scores. When the rule
admits no CVE, the export is empty and keeps the dispositions, so that the criterion records D-087's fail with no
scored CVE (reading 8; review FD-007). It is refused unless every CVE it exports has a schedule (an unprepared reserve
that the rule reaches ends as a label failure), and each schedule it reads has both draws of every CVE complete, no
cut, and each draw's reading of its factoring diff the registered disposition (`export_problems`); a schedule that
contributes no admitted CVE is never read. It is written into a temporary folder and published by one rename once
assembly.json is complete, so an interrupted export leaves nothing to score.

**The supplementary export** (`bundle --dispositions --supplementary`, D-090): both prepared reserves, JMRI then
PDFBox, each from its own schedule, scored with the same frozen method, settings and fits as supplementary CVEs and
reported apart, whatever the reserve rule admits: each whose disposition does not free a place
(`supplementary_cves`, the filter by which the criterion's export keeps the CVEs that hold places). It reads the same
dispositions file, which therefore names both prepared reserves (and SW360 if the rule reaches it). In every other
respect it is the criterion's export (the same checks, records and temporary folder), with its own rule in
assembly.json, and the criterion never reads it. The reserve rule never reads a reserve it does not reach, so naming
one changes neither the criterion's cohort nor its export nor its decision; a reserve the rule admits is in both
exports, and each export's predict scores it.

**The method's added cost** (`cost`, D-090), from public records only (no label), at any time after the draws: per draw
of the fresh schedules (`draw_cost`), the distinct results the CodeQL runner's cache holds under the draw's own result
keys (its pair tests' as its ladders recorded them, and its offer packs' on the reference database its offer names, as
the runner keys them, so that no other result is read) that were written inside its window, from its start (when its
offer made its first file) to the write of its manifest: their number, summed CodeQL evaluation and wall times, and the
longest; the draw's time from its start to its manifest; and its model runs (`stage6_target.draw_audit`: none). These
times come from file timestamps and can be short by under a second after an in-process retry, which rewrites the retried
pack (review FD-013); they are summed and compared unrounded and printed in whole seconds. A draw is marked restarted,
its cost a lower bound, unless its lane's log records one complete run and nothing else (`lane_runs`) and no result of
its own keys was written after it could begin and before its start. Beside them, per CVE, the factoring of QLCoder's
query (`factoring_cost`), the method's one model call (one window, which the built-in and empty-slot settings share),
counted once for both draws: its window and its CodeQL checks together (QLCoder's query on both reference databases
before the window, the factored query on both after it, accepted or not); and QLCoder's synthesis: wall time, model
invocations and the ledger's tokens. Into cost.json and cost.md, whose last section lists the edge cases these records
hold (`edge_cases`): the lanes' runs, restarts, fallback starts, results within a second of a window's edge, and the
factorings'.

The commands, in order (`D=$LWT_DATA_ROOT/data/stage6`, `F=$LWT_DATA_ROOT/data/fresh-v2`, run from this checkout after
`source scripts/env.sh`, whose private_evaluation/ is the fresh test's evaluator registry), each logged under $F:

    # after the method's freeze hash (public inputs only): the queue's draws, then each available reserve's on its own
    # (a reserve without its host and factoring is refused alone); a restart resumes
    setsid --wait python scripts/fresh_host.py draws > "$F/draws.log" 2>&1 < /dev/null
    for R in fresh-v2-reserve-1 fresh-v2-reserve-2; do
        setsid --wait python scripts/fresh_host.py draws --name $R > "$F/draws-$R.log" 2>&1 < /dev/null
    done

    # after the label cutoff, Wed 25 Nov 22:00 SGT (D-091; D-085 had Fri 27 Nov 18:00 SGT):
    # 1. the operator's label decisions (runbook §7) on every chain that ended; a reserve whose chain had not
    # completed by then is a label failure, its chain is stopped (SIGTERM to its process group) and left out of C
    C="--cve CVE-2022-4583 --cve CVE-2022-21675 --cve CVE-2022-39367 --cve CVE-2025-14311 --cve CVE-2026-23907"
    python -m lwt.stage6_labels status $C 2>&1 | tee -a "$F/labels.log"             # every chain ended
    python -m lwt.stage6_labels agreement $C 2>&1 | tee -a "$F/labels.log"
    python -m lwt.stage6_labels drops $C 2>&1 | tee -a "$F/labels.log"      # -> private_evaluation/<CVE>.drops.csv
    python -m lwt.stage6_labels disposition $C --show-disagreements 2>&1 | tee -a "$F/labels.log"   # -> resolutions
    B="$D/labels/final.before-fresh.json"                      # the shared record as the fresh test found it
    [ -e "$B" ] || cp -p "$D/labels/final.json" "$B"           # backed up once, never overwritten
    [ -e "$B" ] && python -m lwt.stage6_labels disposition $C --final >> "$F/labels.log" 2>&1   # $D/labels/final.json

    # 2. each CVE's verified pairs, from the final labels; a chain that ended unavailable shows its reason
    python scripts/fresh_host.py pairs $C 2>&1 | tee -a "$F/pairs.log"

    # 3. each CVE's disposition, the operator's, as JSON, into "$F/dispositions.json": the queued CVEs, both prepared
    # reserves (D-090) and SW360 if the rule reaches it; scored, label failure, no verified pair (none in `pairs`, or
    # a chain that ended unavailable) or ineligible ({"CVE-2022-4583": "scored", ...})

    # 4. the criterion's export, exactly the cohort the reserve rule admits; then the supplementary export (D-090),
    # both prepared reserves that can be scored; each a bundle of its own
    python scripts/fresh_host.py bundle --out "$F/export" --dispositions "$F/dispositions.json" \
        >> "$F/bundle.log" 2>&1
    python scripts/fresh_host.py bundle --out "$F/export-supplementary" --dispositions "$F/dispositions.json" \
        --supplementary >> "$F/bundle-supplementary.log" 2>&1

    # 5. per export, Stage 6's freeze check of each schedule it draws from (else nothing is predicted), then the
    # predictions, both logged
    python scripts/fresh_host.py freeze-check --bundle "$F/export" >> "$F/predict.log" 2>&1 && \
        setsid --wait python -m lwt.stage6_target predict --bundle "$F/export" >> "$F/predict.log" 2>&1
    python scripts/fresh_host.py freeze-check --bundle "$F/export-supplementary" \
        >> "$F/predict-supplementary.log" 2>&1 && setsid --wait python -m lwt.stage6_target predict \
        --bundle "$F/export-supplementary" >> "$F/predict-supplementary.log" 2>&1

    # 6. the scorer on each export, which applies the ladders as the draw records select them
    python -m lwt.stage6_scoring report "$F/export/draws.jsonl" "$F/export/predictions.jsonl" \
        --out "$F/export/report.md" --schedule "$F/export/targets.json" --decisions "$F/export/decisions.json" \
        --level method --twin-rule named_edit --statuses accepted --title "Fresh test scores (D-085)" \
        >> "$F/report.log" 2>&1
    python -m lwt.stage6_scoring report "$F/export-supplementary/draws.jsonl" \
        "$F/export-supplementary/predictions.jsonl" --out "$F/export-supplementary/report.md" \
        --schedule "$F/export-supplementary/targets.json" --decisions "$F/export-supplementary/decisions.json" \
        --level method --twin-rule named_edit --statuses accepted --title "Fresh test, supplementary CVEs (D-090)" \
        >> "$F/report-supplementary.log" 2>&1

    # 7. standard CodeQL's CWE-22 queries (D-080's baseline; D-090) on the cases each export's predict scored, into
    # a folder beside the export: reported beside QLCoder's query, no comparator of the criterion
    setsid --wait python -m lwt.stage6_scoring standard --bundle "$F/export" --out "$F/standard" \
        --statuses accepted --twin-rule named_edit >> "$F/standard.log" 2>&1
    setsid --wait python -m lwt.stage6_scoring standard --bundle "$F/export-supplementary" \
        --out "$F/standard-supplementary" --statuses accepted --twin-rule named_edit \
        >> "$F/standard-supplementary.log" 2>&1

    # 8. the criterion, on the criterion's export alone, from the same dispositions, twice, each into a new folder
    # (D-089): first the primary reading, where the empty slot is an item-3 comparator only where the method installs
    # a slot of its own, then D-087's reading 5, where it is one wherever the factoring was accepted, beside it
    python -m lwt.fresh_criterion "$F/export/draws.jsonl" "$F/export/predictions.jsonl" \
        --schedule "$F/export/targets.json" --dispositions "$F/dispositions.json" \
        --empty-slot installed --out "$F/criterion-installed" >> "$F/criterion.log" 2>&1
    python -m lwt.fresh_criterion "$F/export/draws.jsonl" "$F/export/predictions.jsonl" \
        --schedule "$F/export/targets.json" --dispositions "$F/dispositions.json" \
        --empty-slot factoring --out "$F/criterion-factoring" >> "$F/criterion.log" 2>&1

    # 9. the method's added cost per CVE (D-090), from public records only (it may also run before the cutoff)
    python scripts/fresh_host.py cost --out "$F/cost" >> "$F/cost.log" 2>&1

The criterion's two runs differ only in the empty slot's reading (`--empty-slot`; `factoring` is the code's default,
so each run names its reading). Both use the criterion's other defaults: the primary level (method), the named-edit
twin rule, accepted labels, D-085's queue and reserves, and one host per CVE (never `--two-hosts`). A reserve is
reached only if fewer than three queued CVEs end scorable for reasons that do not depend on the method (label failure,
no verified pair, ineligible), and then in order (`fresh_criterion.scored_cves`). A reserve that has no host and labels
by the cutoff gets the disposition "label failure", which does not depend on the method, and passes its place on
(D-087, reading 12). On an export that holds no CVE, `standard` runs no query.

A development dry run of the wiring (offer, arms, ladders, freeze and export, never `predict`) names its own
schedule, a development CVE, the folder of an existing host and its disposition:

    python scripts/fresh_host.py draws --name fresh-v2-dryrun --development --cve CVE \
        --host CVE=DIR --disposition CVE=accepted
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

from lwt import memory
from lwt import stage6_target as st
from lwt.config import REPO_ROOT, LwtPaths
from lwt.fresh_criterion import METHOD_INDEPENDENT, QUEUE, RESERVES, scored_cves
from lwt.process import CVE_LOCK_ENV, cve_lock, pause, stop_on_signals
from lwt.provenance import code_state, file_sha256, tree_digest

MODEL = "claude-sonnet-5-5"
STAGE_FACTOR = "fresh-v2-factor"          # the factoring windows' ledger stage (the hosts': fresh-v2-target)
WAIT_S = 60
NAME = "fresh-v2"                         # the fresh test's Stage 6 schedule ($LWT_DATA_ROOT/data/stage6/fresh-v2/)
# One schedule for each prepared reserve (D-085's amendment of 25 Nov 00:53; SW360, the third, is not prepared), so
# that each is built, frozen and exported on its own and an excluded reserve never gates the run (review FD-004).
RESERVE_SCHEDULES = {c: f"fresh-v2-reserve-{k}" for k, c in enumerate(RESERVES[:2], 1)}
SCHEDULES = {NAME: QUEUE, **{n: (c,) for c, n in RESERVE_SCHEDULES.items()}}   # each schedule's targets, in order
BATCH = "main"                            # D-085: the frozen fits fit1 and fit2 of the library's batch main
DISPOSITION_SOURCE = "the operator's disposition, D-085's amendment of 24 Nov 18:25"
RESERVE_DISPOSITION_SOURCE = "the operator's disposition, D-085's amendment of 25 Nov 01:59"
DIFF_DISPOSITIONS = {**dict.fromkeys(QUEUE, ("accepted", DISPOSITION_SOURCE)),       # CVE -> (disposition, its source)
                     **dict.fromkeys(RESERVES[:2], ("accepted", RESERVE_DISPOSITION_SOURCE))}
DRY_RUN_SOURCE = "a development dry run's disposition (fresh_host.py draws --disposition)"
NO_CONTROL = {"status": "not_run", "query": None, "arm": None,
              "why": "skipped: D-085's settings have no end-to-end control"}
LABELS_CLOSE = "2026-11-25T22:00:00+08:00"    # D-091: labels close Wed 25 Nov 22:00 SGT (D-085 had Fri 27 Nov 18:00)
CUTOFF_DECISION = "D-091 (labels close Wed 25 Nov 22:00 SGT, moved from D-085's Fri 27 Nov 18:00 SGT)"


def folder(paths: LwtPaths) -> Path:
    return paths.data / "data" / "fresh-v2"


def host(paths: LwtPaths, cve: str) -> dict | None:
    """CVE's host: its one row in the fresh test's rows file (replicate.py --out), or None before it has one."""
    rows = [r for r in memory.jsonl(folder(paths) / "qlcoder_runs.jsonl") if r["cve"] == cve and r["model"] == MODEL]
    if len(rows) > 1:
        raise SystemExit(f"{cve} has {len(rows)} host runs; the fresh test has one per CVE")
    return rows[0] if rows else None


def factor(paths: LwtPaths, cve: str, wait: bool = False) -> dict:
    """CVE's synthesis record and Stage 6's factoring of its query, each written once, under the CVE's lock; the
    factoring's diff copied to factoring.diff."""
    while (h := host(paths, cve)) is None:
        if not wait:
            raise SystemExit(f"{cve} has no host run yet ({folder(paths) / 'qlcoder_runs.jsonl'})")
        pause(WAIT_S, f"{cve}'s host run")
    st.STAGE_FACTOR = STAGE_FACTOR
    out = folder(paths) / cve
    d = st.Draw("fresh-v2", cve, 0, Path(), "", out)        # no fit: neither step reads one
    with cve_lock(cve, paths.data) as held:
        os.environ.update(held)
        try:
            s = st._step(d, "synthesis", lambda: {
                "run_id": h["run_id"], **st.query_record(paths.runs / h["run_id"] / "run_summary.json",
                                                         out / "original")})
            f = st._step(d, "factoring", lambda: st.factoring(d, s, paths))
        finally:
            os.environ.pop(CVE_LOCK_ENV, None)
    if f.get("diff") and not (out / "factoring.diff").exists():
        if file_sha256(Path(f["diff"]["path"])) != f["diff"]["hash"]:
            raise SystemExit(f"{f['diff']['path']} is not the diff its factoring recorded")
        shutil.copy2(f["diff"]["path"], out / "factoring.diff")
    return summary(paths, cve)


def summary(paths: LwtPaths, cve: str) -> dict:
    """CVE's host and factoring as recorded: no label, spec or program of the label chain."""
    out, h = folder(paths) / cve, host(paths, cve) or {}
    s, f = (st._json(out / f"{step}.json") or {} for step in ("synthesis", "factoring"))
    return {"cve": cve, "host": h.get("run_id"), "accepted": h.get("accepted"),
            "accepted_iteration": h.get("accepted_iteration"), "iterations": h.get("iterations"),
            "error_kind": h.get("error_kind"), "synthesis": s.get("status"), "query": s.get("query"),
            "factoring": f.get("status"), "factoring_run": f.get("run_id"), "why": f.get("why"),
            "diff": str(out / "factoring.diff") if (out / "factoring.diff").exists() else None}


# -- D-085's settings: one draw per fit, through Stage 6's steps -------------------------------------------------------

def library_fits(paths: LwtPaths) -> list[Path]:
    """Fit k of the library's batch main for draw k, each refused unless it is the fit the library froze
    (`stage6_target.fit_problems`, as for a scored Stage 6 schedule)."""
    fits = [paths.data / "data" / "stage6" / "library" / BATCH / f"fit{k}" for k in (1, 2)]
    if problems := [p for k, fit in enumerate(fits, 1) for p in st.fit_problems(paths, fit, k, BATCH)]:
        raise SystemExit("not the library's frozen fits: " + "; ".join(problems))
    return fits


def host_records(where: Path) -> tuple[dict, dict]:
    """The synthesis and factoring records in folder WHERE (a host's), refused unless each frozen query and file they
    name (QLCoder's query, the factored host, the factoring diff) still has its recorded hashes."""
    s, f = st._json(where / "synthesis.json"), st._json(where / "factoring.json")
    if s is None or f is None:
        raise SystemExit(f"{where} holds no host's synthesis.json and factoring.json")
    problems = [*(st._hash_problems(s) if s.get("query") else []),
                *(p for art in (f.get("host"), f.get("diff")) if art for p in st._hash_problems(art))]
    if problems:
        raise SystemExit(f"{where}: " + "; ".join(problems))
    return s, f


def write_schedule(paths: LwtPaths, name: str, cves: Sequence[str], fits: Sequence[Path],
                   hosts: Mapping[str, Path], development: bool = False,
                   dispositions: Mapping[str, tuple[str, str]] = DIFF_DISPOSITIONS) -> dict:
    """NAME's schedule in Stage 6's format (`stage6_target.schedule`'s fields), written once: CVES, draw k on fit k of
    BATCH, each fit's digest, no seeds and no controls (D-085's settings have none), each CVE's host folder, and the
    registered DISPOSITIONS of the factoring diffs (CVE -> [disposition, source]), which `bundle` requires each draw's
    reading to be. A later call must name the same targets, fits, hosts and dispositions."""
    path = st.root(paths, name) / "schedule.json"
    want = {"name": name, "targets": list(cves), "fits": [str(Path(f).resolve()) for f in fits],
            "hosts": {c: str(hosts[c]) for c in cves},
            "dispositions": {c: list(dispositions[c]) for c in cves if c in dispositions}}
    if path.exists():
        have = st._json(path)
        if {k: have.get(k) for k in want} != want:
            raise SystemExit(f"{path} schedules {have['targets']} on {have['fits']} with hosts {have.get('hosts')} "
                             f"and dispositions {have.get('dispositions')}, not {want['targets']} on {want['fits']} "
                             f"with hosts {want['hosts']} and dispositions {want['dispositions']}")
        return have
    data = {**want, "fit_digests": [tree_digest(Path(f)) for f in want["fits"]], "batch": BATCH,
            "development": development, "seeds": {}, "controls": False, "block": st.BLOCK, "decision": "D-085",
            "created": st._now(), "code": code_state(REPO_ROOT)}
    st._write_once(path, data)
    return data


def prepare(paths: LwtPaths, name: str, cve: str, where: Path, disposition: tuple[str, str] | None) -> list[st.Draw]:
    """CVE's draws in schedule NAME, made ready for Stage 6's lane: each gets the host's synthesis and factoring records
    from WHERE (written once; on a restart they must still be the host's), the operator's DISPOSITION of an accepted
    factoring's diff, with its source (`stage6_target.read_diff`, written once), and its three controls recorded as
    skipped."""
    s, f = host_records(where)
    if f["status"] == "accepted" and disposition is None:
        raise SystemExit(f"{cve}: its factoring was accepted, and the operator's disposition of its diff is needed")
    out = []
    for d in (x for x in st.draws(paths, name) if x.cve == cve):
        for step, rec in (("synthesis", s), ("factoring", f)):
            if (d.dir / f"{step}.json").exists():
                if st._json(d.dir / f"{step}.json") != rec:
                    raise SystemExit(f"{d.label}: its {step}.json is not its host's ({where})")
            else:
                st._write_once(d.dir / f"{step}.json", rec)
        for control in st.CONTROLS:
            st._step(d, f"controls/{control}", lambda: dict(NO_CONTROL))
        if f["status"] == "accepted" and not (d.dir / "factoring.read.json").exists():
            st.read_diff(paths, name, cve, d.k, *disposition)
        out.append(d)
    return out


def lanes(paths: LwtPaths, name: str, cves: Sequence[str]) -> dict:
    """Stage 6's lane for each of CVES (`python -m lwt.stage6_target lane`), started together as `stage6_target.run`
    starts them, each logged to <schedule>/lane-<CVE>.log, and waited for: their exit codes and each draw's state."""
    procs = {}
    for cve in cves:
        log = (st.root(paths, name) / f"lane-{cve}.log").open("a")
        procs[cve] = subprocess.Popen([sys.executable, "-m", "lwt.stage6_target", "lane", "--name", name,
                                       "--target", cve], stdout=log, stderr=subprocess.STDOUT,
                                      env={**os.environ, "LWT_DATA_ROOT": str(paths.data)})
    codes = {cve: p.wait() for cve, p in procs.items()}
    return {"lanes": codes, "draws": {d.label: draw_state(d) for d in st.draws(paths, name)}}


def draw_state(d: st.Draw) -> dict | str:
    """Draw D's state from its records: its manifest's status, its offer and its ladders' selections."""
    m = st._json(d.dir / "manifest.json")
    if m is None:
        return "no manifest"
    return {"status": m["status"], "run_status": m["run_status"], "reason": m["reason"],
            "offer": m["offer"]["status"], "offered": (m["offer"].get("offered") or {}).get("entry"),
            "ladders": {k: x.get("selected") for k, x in (m["record"].get("ladders") or {}).items()}}


def draws(paths: LwtPaths, *, name: str = NAME, cves: Sequence[str] | None = None,
          hosts: Mapping[str, Path] | None = None, dispositions: Mapping[str, tuple[str, str]] = DIFF_DISPOSITIONS,
          development: bool = False) -> dict:
    """D-085's settings for CVES (by default the targets SCHEDULES registers for NAME), one draw per fit: the schedule
    (`write_schedule`), each draw made ready (`prepare`), then Stage 6's lanes (`lanes`). HOSTS (CVE -> the folder of
    its host's records) defaults to the fresh hosts'; DISPOSITIONS (CVE -> the operator's disposition of its factoring
    diff and its source) to the operator's registered ones."""
    cves = list(cves or SCHEDULES[name])
    hosts = {c: Path((hosts or {}).get(c) or folder(paths) / c) for c in cves}
    write_schedule(paths, name, cves, library_fits(paths), hosts, development, dispositions)
    for cve in cves:
        prepare(paths, name, cve, hosts[cve], dispositions.get(cve))
    return lanes(paths, name, cves)


def export_problems(paths: LwtPaths, name: str) -> list[str]:
    """Why schedule NAME may not be exported (review FD-001): it must have both draws of every scheduled CVE, each with
    a complete manifest, and no cut; each accepted factoring's reading must be the registered disposition, with its
    source, of the diff it recorded; and the fresh test's own schedule must have registered D-085's dispositions."""
    s = st._json(st.root(paths, name) / "schedule.json")
    if s is None:
        return [f"{name} has no schedule"]
    registered = s.get("dispositions") or {}
    problems = [f"draw {k} is cut: D-085 scores both fits" for k in sorted(st.cuts(paths, name))]
    if len(s["fits"]) != 2:
        problems.append(f"{name} schedules {len(s['fits'])} fits, not D-085's two")
    if name in SCHEDULES and registered != {c: list(DIFF_DISPOSITIONS[c]) for c in SCHEDULES[name]
                                            if c in DIFF_DISPOSITIONS}:
        problems.append(f"{name} registered the dispositions {registered}, not the operator's (DIFF_DISPOSITIONS)")
    for d in st.draws(paths, name):
        if ((st._json(d.dir / "manifest.json") or {}).get("run_status")) != "complete":
            problems.append(f"{d.label}: no complete manifest")
        f, read = st._json(d.dir / "factoring.json") or {}, st._json(d.dir / "factoring.read.json")
        want = registered.get(d.cve)
        if f.get("status") == "accepted" and (want is None or read is None or [read.get("disposition"), read.get(
                "why")] != want or read.get("hash") != (f.get("diff") or {}).get("hash")):
            problems.append(f"{d.label}: its diff reading ({read and [read.get('disposition'), read.get('why')]}) "
                            f"is not the registered disposition ({want}) of the diff it recorded")
    return problems


def admitted(dispositions: Mapping[str, str], queue: Sequence[str] | None = None,
             reserves: Sequence[str] | None = None) -> list[str]:
    """The CVEs that hold places under D-087's reserve rule, in order: each queued CVE whose disposition does not free
    its place, then each reserve admitted to a freed place. It is the criterion's own rule
    (`fresh_criterion.scored_cves`, asked with every disposition that holds a place counted as scored); refused when
    the rule reaches a CVE without a disposition. QUEUE and RESERVES default to D-085's."""
    try:
        return scored_cves(queue or QUEUE, reserves or RESERVES,
                           {c: d if d in METHOD_INDEPENDENT else "scored" for c, d in dispositions.items()})
    except ValueError as e:
        raise SystemExit(f"the reserve rule cannot be applied: {e}") from e


def supplementary_cves(dispositions: Mapping[str, str]) -> list[str]:
    """D-090's supplementary CVEs, in order: each prepared reserve (one with a schedule in SCHEDULES) whose disposition
    does not free a place (METHOD_INDEPENDENT), the filter by which the criterion's export keeps the CVEs that hold
    places, whatever D-087's reserve rule admits. Refused when a prepared reserve has no disposition."""
    prepared = [c for c in RESERVES if any(c in cves for cves in SCHEDULES.values())]
    if missing := [c for c in prepared if c not in dispositions]:
        raise SystemExit(f"{', '.join(missing)} has no disposition: the supplementary export (D-090) needs every "
                         "prepared reserve's")
    return [c for c in prepared if dispositions[c] not in METHOD_INDEPENDENT]


RULE = ("D-085: both draws, one per fit, of each CVE that holds a place under D-087's reserve rule (reading 12); the "
        "criterion scores those whose disposition is scored (lwt.fresh_criterion)")
SUPPLEMENTARY_RULE = ("D-090: both draws, one per fit, of each prepared reserve whose disposition does not free a "
                      "place, whatever D-087's reserve rule admits: supplementary CVEs, reported apart, which the "
                      "criterion never reads")


def bundle(paths: LwtPaths, out: Path, name: str | None = None, *, dispositions: Mapping[str, str] | None = None,
           source: Path | None = None, supplementary: bool = False) -> dict:
    """The export, published once as folder OUT. With DISPOSITIONS (CVE -> how it ended: scored, label failure, no
    verified pair, ineligible; the operator's file SOURCE), exactly the cohort D-087's reserve rule admits (`admitted`,
    review FD-004): the queued CVEs that hold places and the admitted reserves, each from its schedule (SCHEDULES), in
    that order; with SUPPLEMENTARY as well, D-090's supplementary export instead: the prepared reserves that can be
    scored (`supplementary_cves`), whatever the rule admits, its rule and cohort recorded as such; with NAME instead
    (a development dry run), that schedule's targets. It is refused while `export_problems` names anything in a
    schedule it exports, or a CVE holding a place has no schedule (an unprepared reserve, which ends as a label
    failure). Then Stage 6's freeze check and records of each schedule (`stage6_target.frozen_records`,
    `write_bundle`: draws.jsonl and targets.json) and assembly.json, so that `stage6_target predict` scores it only on
    final labels and copies their record into it, as for Stage 6's assembled export (its fields are `assemble`'s where
    they apply). Everything is written into a sibling temporary folder, which becomes OUT by one rename once
    assembly.json is complete, so an interrupted export leaves nothing at OUT to score (review FD-002)."""
    if out.exists():
        raise SystemExit(f"{out} exists: an export is published once")
    if (name is None) == (dispositions is None):
        raise SystemExit("an export is the cohort the dispositions admit, or one development schedule (--name)")
    if supplementary and dispositions is None:
        raise SystemExit("the supplementary export (D-090) is decided from the operator's dispositions")
    if dispositions is not None:
        where = {c: s for s, cves in SCHEDULES.items() for c in cves}
        cohort = supplementary_cves(dispositions) if supplementary else admitted(dispositions)
        if missing := [c for c in cohort if c not in where]:
            raise SystemExit(f"{missing} hold places but were not prepared: each ends as a label failure")
        members = {c: where[c] for c in cohort}
    else:
        members = dict.fromkeys((st._json(st.root(paths, name) / "schedule.json") or {}).get("targets") or [], name)
    names = list(dict.fromkeys(members.values()))
    if problems := [p for n in names for p in export_problems(paths, n)] or (
            [] if members or dispositions is not None else ["no target"]):    # FD-007: an empty cohort is exported
        raise SystemExit("not exported: " + "; ".join(problems))
    tmp = out.with_name(f".{out.name}.partial")
    shutil.rmtree(tmp, ignore_errors=True)                   # an interrupted earlier attempt's
    try:
        frozen = {n: st.frozen_records(paths, n) for n in names}
        rows = [r for c, n in members.items() for r in frozen[n] if r["cve"] == c]
        st.write_bundle(tmp, rows, list(members))
        s = {n: st._json(st.root(paths, n) / "schedule.json") for n in names}
        freeze = {n: file_sha256(st.root(paths, n) / "freeze.json") for n in names}
        record = {"at": st._now(), "rule": SUPPLEMENTARY_RULE if supplementary else RULE,
                  "cutoff": LABELS_CLOSE, "cutoff_decision": CUTOFF_DECISION, "switch": [],
                  "exported": [{"schedule": n, "target": c, "freeze_sha256": freeze[n]} for c, n in members.items()],
                  "draws": len(rows), "cut": [],
                  "matched_compute": "not run: D-085's settings have no end-to-end control",
                  "audit": {"superseded": [], "superseded_target_run_tokens": 0, "unresolved_invocations": [],
                            "evaluator_costs": "not in this audit: each label chain's receipts (data/stage6/labels/"
                                               "<CVE>.json, `receipts`)"},
                  "cohort": None if dispositions is None else {
                      "dispositions": dict(dispositions), "admitted": list(members),
                      "scored": ([c for c in members if dispositions[c] == "scored"] if supplementary
                                 else scored_cves(QUEUE, RESERVES, dispositions)),
                      "source": {"path": str(source), "sha256": file_sha256(source)} if source else None,
                      "supplementary": supplementary},
                  "hosts": {c: s[n]["hosts"][c] for c, n in members.items()},
                  "diff_dispositions": {c: (s[n].get("dispositions") or {}).get(c) for c, n in members.items()},
                  "bundle": {f: file_sha256(tmp / f) for f in ("draws.jsonl", "targets.json")},
                  "code": code_state(REPO_ROOT)}
        st._write_once(tmp / "assembly.json", record)
        tmp.rename(out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return record


def verified_pairs(paths: LwtPaths, cves: Sequence[str], rule: str = "named_edit") -> dict[str, dict]:
    """Each CVE's verified pairs as the scorer and the criterion count them (`stage6_scoring.load_targets`, the
    primary `label_cve` view, accepted labels, RULE): after the final labels, a CVE with none ends as "no verified
    pair" (D-087, reading 1). A chain that ended unavailable shows its reason, as predict leaves it out
    (`stage6_labels.ready`, which also refuses labels that are not final; review FD-008). Reads the evaluator registry's
    labels: for the operator, after the cutoff only."""
    from lwt.stage6_labels import ready
    from lwt.stage6_scoring import load_targets, pairs_from, view_pairs
    out, unavailable = {}, ready(paths, cves)
    for t in load_targets(paths, [], ("accepted",), [{"target": c, "cve": c} for c in cves], unavailable):
        out[t.cve] = ({"pairs": None, "why": t.unavailable} if t.unavailable else
                      {"pairs": len(view_pairs(pairs_from(t.checks, rule), t.variants, "label_cve")), "why": None})
    return out


def freeze_checks(paths: LwtPaths, bundle: Path) -> dict:
    """Stage 6's freeze check (`stage6_target.freeze_check`) of each schedule the export in folder BUNDLE draws from, as
    its assembly.json names them, right before predict (reviews FD-003, FD-004): the schedules that contribute
    admitted targets, and none for an empty export or a reserve that is not admitted."""
    record = st._json(bundle / "assembly.json")
    if record is None:
        raise SystemExit(f"{bundle} holds no export (assembly.json)")
    names = list(dict.fromkeys(e["schedule"] for e in record["exported"]))
    checks = {n: st.freeze_check(paths, n) for n in names}
    return {"schedules": names, "ok": all(c["ok"] for c in checks.values()),
            "problems": {n: c["problems"] for n, c in checks.items() if c["problems"]}}


# -- D-090: the method's added cost per CVE, from public records only -------------------------------------------------

def _eval_s(log: str) -> float | None:
    """CodeQL's own evaluation time in an analysis' LOG ("[1/1 eval 1m2.5s] Evaluation done"), in seconds."""
    m = re.search(r"\[\d+/\d+ eval ([0-9hms.]+)\] Evaluation done", log)
    unit = {"h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return sum(float(v) * unit[u] for v, u in re.findall(r"([0-9.]+)(ms|h|m|s)", m.group(1))) if m else None


def _keys(runner, dbs: Sequence[str], queries: Sequence[Path]) -> list[str]:
    """The result key of each of QUERIES on each database of DBS (their keys), as the CodeQL runner keys an analysis
    (`CodeQLRunner.query_key`: the query's and its pack's contents, the database's, CodeQL's version), so that a
    cached result is found by what was analysed, never by a path some log names."""
    from lwt.protocol_a import load_db
    records = [load_db(runner.db_root / k / "db") for k in dbs]
    return list(dict.fromkeys(runner.query_key(db, q.resolve()) for q in queries for db in records))


def _mtime(path: Path) -> float | None:
    return path.stat().st_mtime if path.is_file() else None


def _found(paths: LwtPaths, keys: Sequence[str], begin: float | None, start: float, end: float) -> dict:
    """The results the runner's cache holds under KEYS for work that ran from START to END and could begin at BEGIN
    (POSIX write times, to the sub-second): each distinct key whose result was written in that window, once, with
    CodeQL's own evaluation time and its wall time from its compile's start (compile.log, made then) to its result;
    whether any was written from BEGIN to START, which only an earlier attempt of the same work writes; and the results
    written within a second of START or END, counted or not (the window's edges). Only the folders of KEYS are read,
    and only the logs of those counted."""
    out = {"run": [], "before_start": False, "edges": []}
    for key in dict.fromkeys(keys):
        d = paths.cache / "codeql-results" / key
        if (done := _mtime(d / "LWT_RESULT.json")) is None:
            continue
        inside = start <= done < end
        if min(abs(done - start), abs(done - end)) < 1:
            out["edges"].append({"key": key, "from_start_s": done - start, "from_end_s": done - end,
                                 "counted": inside})
        if inside:
            log, began = d / "analyze.stderr.log", _mtime(d / "compile.log")
            out["run"].append({"key": key, "wall_s": done - began if began else None,
                               "eval_s": _eval_s(log.read_text(errors="replace")) if log.is_file() else None})
        elif begin is not None and begin <= done < start:
            out["before_start"] = True
    return out


def _times(run: Sequence[dict]) -> dict:
    """The analyses RUN together: how many, their summed CodeQL evaluation and wall times, and the longest one's."""
    longest = max(run, key=lambda a: a["wall_s"] or 0, default=None)
    return {"analyses": len(run), "eval_s": sum(a["eval_s"] or 0 for a in run),
            "wall_s": sum(a["wall_s"] or 0 for a in run),
            "longest": {k: longest[k] for k in ("wall_s", "eval_s")} if longest else None}


def lane_runs(log: Path, draws: Sequence[int]) -> dict:
    """What a lane's log LOG records of its runs (`lanes` appends each run's output; Stage 6's lane prints its record,
    a JSON list of its draws, once, as it ends, and a stop or an error writes text): how many records, whether anything
    else was written, and whether the last record lists DRAWS complete. One complete run and nothing else is a lane
    that ran once."""
    text, i, records, other = (log.read_text(errors="replace") if log.is_file() else ""), 0, [], False
    while i < len(text):
        if text[i].isspace():
            i += 1
            continue
        try:
            value, i = json.JSONDecoder().raw_decode(text, i)
        except json.JSONDecodeError:
            other, i = True, (text.find("\n", i) + 1) or len(text)
            continue
        if isinstance(value, list):
            records.append(value)
        else:
            other = True
    complete = sorted(r.get("draw") for r in (records[-1] if records else []) if isinstance(r, dict)
                      and r.get("run_status") == "complete") == sorted(draws)
    return {"records": len(records), "other_output": other, "complete": complete,
            "once": len(records) == 1 and not other and complete}


def draw_cost(paths: LwtPaths, runner, d: st.Draw, begin: float | None, start: float | None, source: str,
              lane_once: bool) -> dict:
    """Draw D's added cost (D-090), from its own result keys (`_found`): its pair tests' as its ladders recorded them,
    and those of the packs its offer wrote (every query.ql under offer/) on the reference database its offer names,
    counted if their results were written from START (when its lane began it, as SOURCE says) to the write of its
    manifest: their number, summed times and longest; the draw's time from START to its manifest; and its model runs
    (`stage6_target.draw_audit`: the runs it started and their tokens). It is restarted, its cost a lower bound, unless
    its lane ran once (LANE_ONCE, `lane_runs`) and no result of its keys was written after it could begin (BEGIN, the
    previous draw's manifest or the schedule's last preparation) and before START."""
    offer = st._json(d.dir / "offer.json") or {}
    keys = _keys(runner, [r["db"] for r in (offer.get("reference") or {}).values() if r.get("db")],
                 sorted((d.dir / "offer").rglob("query.ql")))
    keys += [k for t in ((st._json(d.dir / "ladders.json") or {}).get("tests") or {}).values()
             for v in ("vulnerable", "fixed") if (k := (t.get(v) or {}).get("result_key"))]
    end = _mtime(d.dir / "manifest.json")
    found = _found(paths, keys, begin, start, end) if start and end else {"run": [], "before_start": False,
                                                                          "edges": []}
    audit = st.draw_audit(paths, d)
    return {"start": {"at": datetime.fromtimestamp(start).astimezone().isoformat() if start else None,
                      "from": source},
            "restarted": not lane_once or found["before_start"], **_times(found["run"]),
            "draw_s": end - start if start and end else None, "edges": found["edges"],
            "model_runs": {"runs": audit["runs"], "tokens": audit["tokens"]}}


def factoring_cost(paths: LwtPaths, runner, where: Path, dbs: Sequence[str], usage: Mapping | None) -> dict:
    """The factoring of QLCoder's query in host folder WHERE, the method's one model call per CVE (one window, which the
    built-in and empty-slot settings share), counted once for both draws: its model window (factor_summary.json's
    invocations, and USAGE, the ledger's tokens as the draw's manifest holds them), and its CodeQL checks together,
    which run QLCoder's query on both reference databases before the window and the factored query on both after it,
    accepted or not: the distinct results of their keys (`_keys`, `_found`; the databases and the factored query from
    its factor_summary.json, else DBS and its record) written between its start (its run marker, factoring.run) and
    the write of its record; and the window and the checks together."""
    f, s = (st._json(where / f"{x}.json") or {} for x in ("factoring", "synthesis"))
    summary = (st._json(paths.runs / f["run_id"] / "factor_summary.json") if f.get("run_id") else None) or {}
    windows = summary.get("invocations") or []
    dbs = sorted(r["db"] for r in (summary.get("reference") or {}).values() if r.get("db")) or list(dbs)
    factored = summary.get("factored") or (f.get("host") or {}).get("query")
    original = _keys(runner, dbs, [Path(s["query"])]) if s.get("query") else []
    changed = _keys(runner, dbs, [Path(factored)]) if factored else []
    start, end = _mtime(where / "factoring.run"), _mtime(where / "factoring.json")
    found = _found(paths, original + changed, None, start, end) if start and end else {"run": [], "edges": []}
    window = sum(w.get("wall_s") or 0 for w in windows) if windows else None
    checks = _times(found["run"])
    return {"run": f.get("run_id"), "status": f.get("status"),
            "window": {"invocations": len(windows), "wall_s": window, "usage": usage}, "checks": checks,
            "keyed_alike": bool(set(original) & set(changed)), "edges": found["edges"],
            "total_wall_s": (window or 0) + checks["wall_s"]}


def cost(paths: LwtPaths, out: Path, names: Sequence[str] | None = None) -> dict:
    """D-090's added cost of the method per CVE, from public records only (no label), into a new folder OUT (cost.json
    and cost.md): `draw_cost` for each draw of the schedules NAMES (by default the fresh test's that exist). A draw
    could begin once the previous draw's manifest was written, or, for a first draw, once the schedule's last draw was
    prepared, the lanes starting together after it; its lane began it when its offer made its first file, else
    (no offer file) at that bound, which for a first draw is an upper bound. Each CVE's lane log tells whether its
    lane ran once (`lane_runs`). Beside them, per CVE, the factoring (`factoring_cost`) and QLCoder's synthesis (its
    run's row in the rows file and the ledger's tokens)."""
    if out.exists():
        raise SystemExit(f"{out} exists: the cost report is written to a new folder")
    names = [n for n in (names or SCHEDULES) if (st.root(paths, n) / "schedule.json").is_file()]
    runner, cves = st._runner(paths), {}
    for n in names:
        s, all_draws = st._json(st.root(paths, n) / "schedule.json"), st.draws(paths, n)
        prepared = max((t for d in all_draws for p in (*(d.dir / "controls").glob("*.json"),
                                                        d.dir / "factoring.read.json") if (t := _mtime(p))),
                       default=None)
        for cve in s["targets"]:
            ds = [d for d in all_draws if d.cve == cve]
            lane = lane_runs(st.root(paths, n) / f"lane-{cve}.log", [d.k for d in ds])
            per_draw, previous, manifest = {}, None, None
            for d in ds:
                begin = previous or prepared
                # when each offer file was made here (st_ctime): its pack files are copies, which keep their mtimes
                files = [p.stat().st_ctime for p in (d.dir / "offer").rglob("*") if p.is_file()]
                start, source = ((min(files), "the first file its offer made") if files else
                                 (begin, "the previous draw's manifest" if previous else
                                  "the schedule's last preparation (an upper bound)"))
                per_draw[d.k] = draw_cost(paths, runner, d, begin, start, source, lane["once"])
                manifest, previous = manifest or st._json(d.dir / "manifest.json"), _mtime(d.dir / "manifest.json")
            tokens, row = (manifest or {}).get("tokens") or {}, host(paths, cve) or {}
            where = Path(s["hosts"][cve])
            cves[cve] = {"schedule": n, "lane": lane, "draws": per_draw,
                         "factoring": factoring_cost(paths, runner, where, _databases(ds), tokens.get("factoring")),
                         "synthesis": {"run": (st._json(where / "synthesis.json") or {}).get("run_id"),
                                       "wall_s": row.get("wall_s"), "iterations": row.get("iterations"),
                                       "usage": tokens.get("synthesis")}}
    record = {"at": st._now(), "decision": "D-090", "schedules": names, "cves": cves, "code": code_state(REPO_ROOT)}
    out.mkdir(parents=True)
    st._write_once(out / "cost.json", record)
    (out / "cost.md").write_text(cost_text(record))
    return record


def _databases(ds: Sequence[st.Draw]) -> list[str]:
    """The reference databases the pair tests of draws DS ran on, by key."""
    tests = [t for d in ds for t in ((st._json(d.dir / "ladders.json") or {}).get("tests") or {}).values()]
    return sorted({t[v]["db"] for t in tests for v in ("vulnerable", "fixed") if (t.get(v) or {}).get("db")})


def edge_cases(record: Mapping) -> list[str]:
    """The edge cases in cost.json's RECORD, one line each: the lanes' runs, restarted draws, draws timed from a
    fallback start, results written within a second of a draw's window's edges, and the factorings' (not accepted,
    QLCoder's query and the factored one keyed alike, more than one window, results near their edges)."""
    draws = [(f"{c} draw {k}", d) for c, x in record["cves"].items() for k, d in x["draws"].items()]
    factorings = [(c, x["factoring"]) for c, x in record["cves"].items()]

    def edge(name, e, end):
        t, mark = ((e["from_start_s"], "its start") if abs(e["from_start_s"]) < abs(e["from_end_s"]) else
                   (e["from_end_s"], end))
        return (f"{name}: a result {abs(t):.2f} s {'after' if t >= 0 else 'before'} {mark} "
                f"({'counted' if e['counted'] else 'not counted'})")

    def listed(items):
        return "; ".join(items) or "none"
    once = [c for c, x in record["cves"].items() if x["lane"]["once"]]
    other = [f"{c} ({x['lane']['records']} record(s)" + (", other output" if x["lane"]["other_output"] else "") + ")"
             for c, x in record["cves"].items() if not x["lane"]["once"]]
    return [
        "- Lane runs (a lane's log gets its record, a list of its draws, once per run, as the run ends, and any stop "
        "or error as text): one complete run and nothing else for " + listed(once) + "; otherwise: " + listed(other)
        + ".",
        "- Restarted draws (a lane run otherwise, or a result of the draw's own keys written after it could begin and "
        "before its start; such a draw's cost is a lower bound): "
        + listed(name for name, d in draws if d["restarted"]) + ".",
        "- Draws timed from a fallback start (no offer file): "
        + listed(f"{name} ({d['start']['from']})" for name, d in draws
                 if not d["start"]["from"].startswith("the first")) + ".",
        "- Results written within a second of a draw's start or manifest (counted only inside its window, by their "
        "sub-second write times): " + listed(edge(name, e, "its manifest") for name, d in draws for e in d["edges"])
        + ".",
        "- Factorings not accepted: "
        + listed(f"{c} ({f['status']})" for c, f in factorings if f["status"] != "accepted")
        + "; with QLCoder's query and the factored query keyed alike (fewer than four checks): "
        + listed(c for c, f in factorings if f["keyed_alike"])
        + "; with more than one model window: "
        + listed(c for c, f in factorings if f["window"]["invocations"] > 1)
        + "; with results within a second of their start or record: "
        + listed(edge(c, e, "its record") for c, f in factorings for e in f["edges"]) + "."]


def cost_text(record: Mapping) -> str:
    """cost.json's RECORD as markdown tables, with its edge cases (`edge_cases`)."""
    def sec(x):
        return "–" if x is None else f"{round(x)} s"               # whole seconds, rounded once (review FD-018)

    def used(u):
        return "–" if not u else f"{u['invocations']} model invocation(s), {u['tokens']['total']:,} tokens"

    def longest(x):
        return "–" if not x else f"{sec(x['wall_s'])} (CodeQL eval {sec(x['eval_s'])})"
    lines = ["# The method's added cost per CVE (D-090)", "",
             f"Made at {record['at']} by `python scripts/fresh_host.py cost`, from public records only (no label). "
             "A draw's analyses are the results the CodeQL runner's cache holds under the draw's own result keys (its "
             "pair tests' as its ladders record them, and its offer packs' on the reference database its offer names, "
             "as the runner keys them; nothing else in the cache is read) that were written inside the draw's window, "
             "from its start (when its offer made its first file) to the write of its manifest; each distinct key "
             "counts once. CodeQL eval is CodeQL's own evaluation time; wall runs from the compile's start to the "
             "result. A draw's time runs from its start to its manifest; it also holds the compile-only checks, which "
             "leave no record, and the building of every arm of D-085's settings. The draws start no model run. The "
             "factoring of QLCoder's query is the method's one model call per CVE (one window, which the built-in and "
             "empty-slot settings share), counted once for both draws, with its CodeQL checks: QLCoder's query on both "
             "reference databases before the window and the factored query on both after it.", "",
             "## The draws' CodeQL work", "",
             "| CVE | Draw | Analyses | CodeQL eval (sum) | Wall (sum) | Longest analysis (wall) | Draw (start to "
             "manifest) | Model runs |", "|---|---|---|---|---|---|---|---|"]
    for cve, c in record["cves"].items():
        for k, d in c["draws"].items():
            note = "; restarted: lower bound" if d["restarted"] else ""
            note += "" if d["start"]["from"].startswith("the first") else f"; from {d['start']['from']}"
            lines.append(f"| {cve} | {k} | {d['analyses']} | {sec(d['eval_s'])} | {sec(d['wall_s'])} | "
                         f"{longest(d['longest'])} | {sec(d['draw_s'])}{note} | {len(d['model_runs']['runs'])} |")
    lines += ["", "## Beside them: the factoring and QLCoder's synthesis", "",
              "| CVE | Factoring: model window | Factoring: CodeQL checks | Factoring: window and checks | "
              "QLCoder's synthesis |", "|---|---|---|---|---|"]
    for cve, c in record["cves"].items():
        f, q = c["factoring"], c["synthesis"]
        w, x = f["window"], f["checks"]
        lines.append(f"| {cve} | {f['status']}: {w['invocations']} window, wall {sec(w['wall_s'])}; "
                     f"{used(w['usage'])} | {x['analyses']} analyses, CodeQL eval {sec(x['eval_s'])}, wall "
                     f"{sec(x['wall_s'])} | {sec(f['total_wall_s'])} | {q['iterations']} iteration(s), wall "
                     f"{sec(q['wall_s'])}; {used(q['usage'])} |")
    lines += ["", "## Edge cases in these records", "", *edge_cases(record)]
    return "\n".join(lines) + "\n"


def _pairs(values: Sequence[str]) -> dict[str, str]:
    return dict(v.split("=", 1) for v in values)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("factor")
    p.add_argument("--cve", required=True)
    p.add_argument("--wait", action="store_true", help="wait for the host's row first")
    sub.add_parser("status").add_argument("--cve", action="append", default=[])
    p = sub.add_parser("draws", help="D-085's settings with both fits (Stage 6's offer, arms, ladders and manifest)")
    p.add_argument("--name", default=NAME, help="the schedule (a development dry run's own)")
    p.add_argument("--cve", action="append", help="the targets (default: D-085's queue)")
    p.add_argument("--host", action="append", default=[], metavar="CVE=DIR", help="a host's folder (dry run)")
    p.add_argument("--disposition", action="append", default=[], metavar="CVE=accepted",
                   help="the operator's disposition of a dry run host's factoring diff")
    p.add_argument("--development", action="store_true", help="a development dry run")
    sub.add_parser("pairs", help="each CVE's verified pairs, from the final labels (after the cutoff)").add_argument(
        "--cve", action="append", required=True)
    sub.add_parser("freeze-check", help="Stage 6's freeze check of each schedule an export draws from").add_argument(
        "--bundle", type=Path, required=True)
    p = sub.add_parser("bundle", help="the freeze check and the export (draws.jsonl, targets.json, assembly.json)")
    p.add_argument("--out", type=Path, required=True)
    which = p.add_mutually_exclusive_group(required=True)
    which.add_argument("--dispositions", type=Path, help="the operator's JSON: CVE -> how it ended (the cohort)")
    which.add_argument("--name", help="a development dry run's schedule, exported whole")
    p.add_argument("--supplementary", action="store_true", help="D-090's export, with --dispositions: the prepared "
                   "reserves that can be scored, whatever the reserve rule admits")
    p = sub.add_parser("cost", help="the method's added cost per CVE (D-090), from public records only")
    p.add_argument("--out", type=Path, required=True, help="a new folder for cost.json and cost.md")
    p.add_argument("--name", action="append", help="the schedules (default: the fresh test's that exist)")
    a = ap.parse_args(argv)
    if a.cmd == "draws" and a.name in SCHEDULES and (a.cve or a.host or a.disposition or a.development):
        raise SystemExit(f"{a.name} is the fresh test's schedule: its targets, hosts and dispositions are registered")
    if a.cmd == "bundle" and a.name in SCHEDULES:
        raise SystemExit(f"{a.name} is exported as the cohort its dispositions admit (--dispositions)")
    paths = LwtPaths.from_env()
    if a.cmd not in ("status", "pairs", "freeze-check", "cost"):
        stop_on_signals()     # SIGTERM or SIGINT: the running step stops its own process groups, then this one exits
    if a.cmd == "factor":
        print(json.dumps(factor(paths, a.cve, a.wait)), flush=True)
    elif a.cmd == "draws":
        out = draws(paths, name=a.name, cves=a.cve, hosts=_pairs(a.host),
                    dispositions={**DIFF_DISPOSITIONS, **{c: (x, DRY_RUN_SOURCE) for c, x in
                                                          _pairs(a.disposition).items()}},
                    development=a.development)
        print(json.dumps(out, indent=2), flush=True)
        return 1 if any(code != 0 for code in out["lanes"].values()) else 0   # a failed lane fails the command
    elif a.cmd == "freeze-check":
        out = freeze_checks(paths, a.bundle)
        print(json.dumps(out, indent=2), flush=True)
        return 0 if out["ok"] else 1
    elif a.cmd == "pairs":
        print(json.dumps(verified_pairs(paths, a.cve), indent=2), flush=True)
    elif a.cmd == "bundle":
        given = json.loads(a.dispositions.read_text()) if a.dispositions else None
        print(json.dumps(bundle(paths, a.out, a.name, dispositions=given, source=a.dispositions,
                                supplementary=a.supplementary), indent=2), flush=True)
    elif a.cmd == "cost":
        record = cost(paths, a.out, a.name)
        print(json.dumps({"out": str(a.out), "draws": {c: {k: d["analyses"] for k, d in x["draws"].items()}
                                                       for c, x in record["cves"].items()}}), flush=True)
    else:
        cves = a.cve or sorted({r["cve"] for r in memory.jsonl(folder(paths) / "qlcoder_runs.jsonl")})
        for cve in cves:
            print(json.dumps(summary(paths, cve)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
