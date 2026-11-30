#!/usr/bin/env python3
"""Generate the report's result tables from artifacts, so that no table holds a hand-typed number (AGENTS.md rule 9).

    python3 report/tables/make_tables.py [--decisions FILE] [--scorer-md FILE] [--summary FILE]
        [--replication-queries FILE] [--ledger FILE] [--until TIME] [--bundle DIR] [--schedule DIR]
        [--library-batch DIR] [--library-record DIR] [--target NAME ...] [--out DIR]

Writes into OUT (default: this folder):
    tab_rq1_variants.tex   tab:rq1-variants: Protocol A of the replication's accepted queries on the variants
    tab_heldout_pairs.tex  tab:main-table: pairs completed per arm, target and draw, the success items, the status
    tab_heldout_draws.tex  tab:apdx-draws: each draw's status, offered summary and note
    tab_costs.tex          tab:apdx-costs: costs of the method and its controls
    tab_ledger.tex         tab:apdx-ledger: model calls in the ledger by stage, tool and model
    tab_library.tex        tab:library (Section 4.4): the frozen library fits, per source and fit
    meta.tex               \\TablesGenerated, \\HeldoutLevel, \\LedgerSnapshot (used in captions)
Each file is a whole tabular, which the chapters \\input; it starts with % lines that name each input with its
SHA-256 (or "missing"). A missing input renders as \\tbd{<what>}. An input inside a git worktree is read as committed (its version in
HEAD; a file HEAD does not hold counts as missing), so a table never cites a file that is still moving. Only the standard library is used, nothing but the
inputs below is read, the ledger is opened read-only, and no model or CodeQL runs.

Inputs and the fields they must hold:
- --decisions: the Stage 6 scorer's `report --decisions FILE` output (`lwt.stage6_scoring.decisions`, branch
  s6-scoring): a list, one object per scheduled target, with "target", "cve" and "draws": {"1"|"2": {"status",
  "items": {"1","2","3"}, "repairs": [pair id], "silenced": {"method": [...], "operation": [...]}, ...}}; since
  s6-scoring 92f31f2 also "level" (the primary level), "unavailable", "pair_families" ({pair id: {"family",
  "edit"}}) and per draw "offer", "note" and "pair_counts" ({arm: {level: {"complete", "unknown", "total"}}}, null
  for each arm of an unavailable target). Pair counts are read at the target's "level"; a cell shows "unavailable"
  for a null arm, a dash for 0 scored pairs, and TBD when the level is absent.
- --scorer-md: the scorer's markdown report (`report --out FILE`, `lwt.stage6_scoring.render`). Per target
  ("## <target>"), its "### Pairs" table (pair id -> family) and per draw ("### Draw N") the primary score table
  (column "label_cve: complete pairs", "k/n", "k/n (u unknown)" or "–" for 0 pairs), at the level its "Primary,
  <words>:" line names; an arm missing from a draw's table did not run. Its counts are used only where decisions.json
  has none at the target's selected level (no decisions.json, one without pair_counts, or an older one without that
  level) and only at that level; otherwise it is a cross-check.
- --summary: the evaluator's summary.json (`lwt.evaluate`, branch s7-evaluator), key
  protocol_a_label_views.groups.replication.{subjects.<CVE>, pooled}.<view> with confusion counts tp, fn, fp, tn,
  errors_unsafe, errors_safe and balanced_accuracy; views label_cve (primary) and agreed (sensitivity).
- --replication-queries: reports/protocol_a/replication_queries.md (scripts/variant_metrics.py), the agreed-label
  rows only, used for the sensitivity cells while --summary lacks them (and cross-checked when both exist).
- --ledger: the usage ledger (SQLite, `invocations`), as scripts/usage_table.py reads it; --until bounds the ledger
  table.
  --until is an ISO time (one without an offset is Singapore time), converted to UTC, in which the ledger stores
  started_at, and compared with it as a time (julianday), never as a string.
- --bundle (assembly.json) or --schedule: the exported draws' frozen run ids (each draw's manifest.json "runs", checked
  against the hash in its schedule's freeze.json), for the per-target cost rows, scratch per draw, the work kept apart
  (cut draws, superseded schedules) and each fit's break-even from its own draw (load_frozen).
- --library-batch: a library batch folder with attempts.jsonl ("fit", "runs" per attempt), for the construction
  rows. Its
  entries/<attempt>/summary.json (lwt.library) give each attempt's scorecards, gates, lifts and operation.
- --library-record: the frozen fits' committed records, fit1/LIBRARY.json and fit2/LIBRARY.json (lwt.library
  freeze: "attempts", "entries" admitted, "rejected" with "why", "cost" per run), for the library table.
"""

from __future__ import annotations

import os
import argparse
import hashlib
import json
import re
import sqlite3
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPORT_REPO = HERE.parent.parent                      # the worktree that holds report/
DATA_ROOT = Path(os.environ.get("LWT_DATA_ROOT", Path.home() / "qlvet-data"))
SGT = timezone(timedelta(hours=8))

# Default inputs. Stage 6 paths are not fixed yet: pass --decisions and --scorer-md once the scorer has run.
DEFAULTS = {
    "summary": Path("~/repo/lwt-s7-eval/reports/summary.json").expanduser(),
    "replication_queries": REPORT_REPO / "reports" / "protocol_a" / "replication_queries.md",
    "ledger": DATA_ROOT / "ledger" / "usage.sqlite3",
    "library_batch": DATA_ROOT / "data" / "stage6" / "library" / "main",     # the frozen batch (coordinator, 22 Nov)
    # the frozen fits' committed records (branch stage6, 6dd9814: reports/stage6/library/main/fit{1,2}/LIBRARY.json)
    "library_record": Path("~/repo/lwt-stage6/reports/stage6/library/main").expanduser(),
}
# The scheduled targets (docs/STAGE6_PROTOCOL.md section 3), used only to label columns when no decisions exist yet.
DEFAULT_SCHEDULE = [("mpxj", "CVE-2020-35460"), ("goomph", "CVE-2022-26049")]
# Public names of the subjects, for column and row labels: the runners name a target by its CVE id
# (s6-runners lwt.stage6_target: draw_record(d.cve, d.cve, ...)). Public name and CVE id only.
# The library sources' names are their repositories' (stage6 6dd9814, configs/split.yaml: "repository" of each
# development and library_source subject).
PUBLIC_NAMES = {"CVE-2020-35460": "mpxj", "CVE-2022-26049": "goomph", "CVE-2022-22932": "karaf",
                "CVE-2018-1002200": "plexus-archiver", "CVE-2018-1002202": "zip4j", "CVE-2018-1002201": "zt-zip",
                "CVE-2022-4244": "plexus-utils", "CVE-2023-37460": "plexus-archiver"}


def shown(target: str, cve: str) -> str:
    """A target's label: its public name when the target is named by its CVE id, else its own name."""
    return PUBLIC_NAMES.get(cve, target) if target == cve else target
DRAWS = (1, 2)
# tab:rq1-variants rows: development subjects (public names; no held-out subject is listed here).
TABLE1_SUBJECTS = [("plexus-archiver", "CVE-2018-1002200"), ("zip4j", "CVE-2018-1002202")]
# tab:main-table rows: lwt.stage6_records.ARMS, in plain names (the arm "learned_no_conditions" is "learned without
# prerequisites" in the report: only prerequisites() is replaced by any(); D-067).
SLOT_ARMS = [("original", "Original (untouched)"), ("none", "None"), ("builtin", "Built-in rule"),
             ("simple_memory", "Simple memory"), ("learned_no_conditions", "Learned without prerequisites"),
             ("learned", "Learned"), ("hand_written", "Hand-written rule")]
CONTROL_ARMS = [("scratch", "Scratch"), ("simple_memory_stage5", "Simple memory as in Stage~5"),
                ("matched_compute", "Matched compute")]
FAMILY_WORDS = {"T07F": "another value", "T08F": "result ignored", "T09F": "after the write",
                "T04B": "helper result ignored"}
# The scorer's markdown names its primary level in words ("Primary, <words>:"; lwt.stage6_scoring.LEVELS at s6-scoring
# 9165673), mapped back to the level keys of decisions.json.
MD_LEVELS = {"method level (QLCoder's rule)": "method", "at the operation": "operation",
             "method level, the write method counted too": "method_with_sink"}
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
LEVEL_WORDS = {"method": "the method level", "operation": "the protected operation",
               "method_with_sink": "the method level (the write method counted too)"}
STATUS_WORDS = {"scored": "scored", "rejected_synthesis": "rejected synthesis", "fallback": "fallback",
                "integration_failure": "integration failure", "no_query": "no query", None: "no record"}
# tab:apdx-costs: each exported draw's runs, by the run ids its frozen manifest lists (stage6 lwt.stage6_target:
# manifest.json "runs", whose SHA-256 the schedule's freeze.json holds; keys "synthesis", "factoring",
# "scratch:<run id>" for each scratch run, "simple_memory_stage5", "matched_compute"). Draw k uses fit k, and its
# scratch runs give fit k's saving; cut draws and superseded schedules are listed apart and never enter a saving
# (pre-launch review S6-PL-008). The method itself runs no agent window per target: offer and install are scripts
# (protocol section 2).
SHARED_QLCODER, SHARED_FACTORING = "QLCoder draws (shared)", "Factoring (shared)"
RUN_ROWS = [(SHARED_QLCODER, "synthesis"), (SHARED_FACTORING, "factoring"), ("Scratch", "scratch"),
            ("Simple memory as in Stage~5", "simple_memory_stage5"), ("Matched compute", "matched_compute")]
TOKENS = ("COALESCE(input_tokens, 0) + COALESCE(cache_read_tokens, 0) + COALESCE(cache_write_tokens, 0) "
          "+ COALESCE(output_tokens, 0)")


# -- small helpers ------------------------------------------------------------------------------------------------

def sha(path: Path | None) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16] if path and path.is_file() else "missing"


def full_sha(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def tex(text: str) -> str:
    """TEXT for typesetting: LaTeX's special characters escaped."""
    return re.sub(r"([_&%#$])", r"\\\1", str(text)).replace("{", r"\{").replace("}", r"\}")


def tbd(what: str) -> str:
    """A visible TBD cell; WHAT (not printed) names the missing input."""
    return r"\tbd{" + re.sub(r"[{}%#\\]", "", what) + "}"


def utc_instant(text: str) -> str:
    """TEXT, an ISO 8601 time, in UTC as the ledger writes started_at; a time without an offset is Singapore time
    (Asia/Singapore is UTC+8 throughout)."""
    t = datetime.fromisoformat(text)
    return (t if t.tzinfo else t.replace(tzinfo=SGT)).astimezone(timezone.utc).isoformat()


def three(v) -> str:
    return {True: "yes", False: "no", None: "undecided"}[v]


def header(name: str, inputs: dict[str, tuple[str, str]], notes: list[str]) -> list[str]:
    """The % lines that open a generated file: its inputs as (provenance, SHA-256 prefix), then notes."""
    now = datetime.now(SGT).strftime("%Y-%m-%d %H:%M SGT")
    out = [f"% GENERATED by report/tables/make_tables.py at {now} -- do not edit by hand ({name}).",
           "% Inputs (provenance, SHA-256 prefix of the content read):"]
    out += [f"%   {k}: {prov} ({digest})" for k, (prov, digest) in inputs.items()]
    out += [f"% Note: {n}" for n in notes]
    return out


def text_sha(text: str | None) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16] if text is not None else "missing"


def read_json(path: Path | None):
    return json.loads(path.read_text()) if path and path.is_file() else None


def git(cwd: Path, *cmd: str):
    import subprocess
    return subprocess.run(["git", "-C", str(cwd), *cmd], capture_output=True, text=True)


def load_text(path: Path | None, allow_uncommitted: bool) -> tuple[str | None, str, str | None]:
    """PATH's text as committed: (text or None, provenance, note or None). Inside a git worktree, the version that
    HEAD holds ("git <commit>:<path>"); a file HEAD does not hold (untracked, or only staged) is missing, and a working
    copy with later edits is noted while its committed version is read. Outside any worktree (the data root), the
    file itself. ALLOW_UNCOMMITTED reads the working copy instead, for previews only."""
    if not path:
        return None, "(not given)", None
    if not path.is_file():
        return None, f"{path} (missing)", None
    inside = git(path.parent, "rev-parse", "--is-inside-work-tree").returncode == 0
    if not inside:
        return path.read_text(), str(path), None
    if allow_uncommitted:
        return path.read_text(), f"{path} (working copy)", "read from the working copy (--allow-uncommitted)"
    commit = git(path.parent, "rev-parse", "--short", "HEAD").stdout.strip()
    shown = git(path.parent, "show", f"HEAD:./{path.name}")
    if shown.returncode != 0:
        return None, f"{path} (not committed)", f"{path.name} is not in HEAD ({commit}) of its worktree: treated as missing"
    note = None
    if shown.stdout != path.read_text():
        note = f"{path.name}: the working copy has edits after HEAD ({commit}); the committed version is read"
    return shown.stdout, f"git {commit}:{path}", note


def md_tables_after(lines: list[str], start: int) -> tuple[list[list[str]], int]:
    """The markdown table that begins at the first '|' line at or after START: its rows as cell lists (header
    first, separator dropped), and the index after it."""
    i = start
    while i < len(lines) and not lines[i].startswith("|"):
        i += 1
    rows = []
    while i < len(lines) and lines[i].startswith("|"):
        cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
        if not all(re.fullmatch(r"-+:?|:?-+:?", c) for c in cells):
            rows.append(cells)
        i += 1
    return rows, i


# -- the Stage 6 scorer's outputs -----------------------------------------------------------------------------------

def parse_scorer_md(text: str) -> dict[str, dict]:
    """Per target: {"pairs": {pair id: family}, "level", "unavailable", "draws": {draw: {"status", "level",
    "complete": {arm: (k, n, unknown)}, "unavailable": [], "no_level": []}}}, the keys scorer_from_decisions gives.
    The level is the one the draw's "Primary, <words>:" line names (MD_LEVELS; else the words themselves)."""
    lines = text.splitlines()
    out: dict[str, dict] = {}
    target, draw = None, None
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("## "):
            nxt = next((x for x in lines[i + 1:i + 4] if x.strip()), "")
            if nxt.startswith(("Scored variants:", "Unavailable:")):
                target, draw = line[3:].strip(), None
                out[target] = {"pairs": {}, "draws": {}, "level": None, "unavailable": None}
                if nxt.startswith("Unavailable:"):
                    out[target]["unavailable"] = nxt[len("Unavailable:"):].split(". Its scheduled draws")[0].strip()
            else:
                target, draw = None, None
        elif target and line.startswith("### Pairs"):
            rows, i = md_tables_after(lines, i + 1)
            head = rows[0] if rows else []
            for r in rows[1:]:
                rec = dict(zip(head, r))
                family = rec.get("Pair", "").split("→")[-1].strip()
                if rec.get("Anchor") and rec.get("Twin"):
                    out[target]["pairs"][f"{rec['Anchor']}/{rec['Twin']}"] = family
            continue
        elif target and (m := re.match(r"### Draw (\d+)", line)):
            draw = int(m.group(1))
            out[target]["draws"][draw] = {"status": None, "level": None, "complete": {}, "unavailable": [],
                                          "no_level": []}
        elif target and line.startswith("### "):
            draw = None
        elif target and draw is not None and (m := re.match(r"Record: status (\w+)", line)):
            out[target]["draws"][draw]["status"] = m.group(1)
        elif target and draw is not None and line.startswith("Primary, "):
            words = line[len("Primary, "):].rstrip().removesuffix(":")
            words = words.removesuffix(" (the legacy pair test is on the reference pair)")
            out[target]["level"] = out[target]["draws"][draw]["level"] = MD_LEVELS.get(words, words)
            rows, i = md_tables_after(lines, i + 1)
            head = rows[0] if rows else []
            col = head.index("label_cve: complete pairs") if "label_cve: complete pairs" in head else None
            for r in rows[1:]:
                if col is None or col >= len(r):
                    continue
                if r[col] in ("–", "—", "-"):         # the scorer's _rate prints a dash for 0 of 0 pairs
                    out[target]["draws"][draw]["complete"][r[0]] = (0, 0, 0)
                    continue
                m = re.match(r"(\d+)/(\d+)(?: \((\d+) unknown\))?", r[col])
                if m:
                    out[target]["draws"][draw]["complete"][r[0]] = (int(m.group(1)), int(m.group(2)),
                                                                    int(m.group(3) or 0))
            continue
        i += 1
    for tg in out.values():
        for dr in tg["draws"].values():
            dr["level"] = dr["level"] or tg["level"]
    return out


def scorer_from_decisions(decisions) -> dict | None:
    """Per target, the shape parse_scorer_md returns, read from decisions.json: the target's "pair_families"
    ({pair id: {"family", "edit"}}) and each draw's "pair_counts" ({arm: {level: {"complete", "unknown", "total"}}}),
    "offer" and "note" (s6-scoring's decisions() after 92f31f2). None when decisions.json does not hold them."""
    if not decisions or not all("pair_families" in tg for tg in decisions):
        return None
    out = {}
    for tg in decisions:
        level = tg.get("level") or "method"          # the primary level the scorer selected (S6-SCORE-018)
        draws = {}
        for d, r in (tg.get("draws") or {}).items():
            if "pair_counts" not in r:
                return None
            complete, unavailable, no_level = {}, [], []
            for arm, c in (r.get("pair_counts") or {}).items():
                if c is None:                        # an unavailable target's recorded arm: no counts (S6-SCORE-018)
                    unavailable.append(arm)
                elif not isinstance(c.get(level), dict):
                    no_level.append(arm)             # this scorer did not write the selected level for the arm
                else:
                    lc = c[level]
                    complete[arm] = (lc["complete"], lc["total"], lc["unknown"])
            draws[int(d)] = {"status": r.get("status"), "offer": r.get("offer"), "note": r.get("note"),
                             "complete": complete, "unavailable": unavailable, "no_level": no_level, "level": level}
        out[tg["target"]] = {"pairs": {pid: (v or {}).get("family") for pid, v in tg["pair_families"].items()},
                             "draws": draws, "level": level, "unavailable": tg.get("unavailable")}
    return out


def compare_sources(json_scorer: dict, md_scorer: dict) -> list[str]:
    """Where the markdown disagrees with decisions.json, per target, draw and arm (for the header). A target whose
    markdown is at another level than decisions.json is not compared."""
    out = []
    for name, tg in json_scorer.items():
        mt = md_scorer.get(name)
        if not mt or not mt["draws"]:
            continue
        if mt["level"] not in (None, tg["level"]):
            out.append(f"{name}: not compared (markdown at {mt['level']}, decisions.json at {tg['level']})")
            continue
        for d, dr in tg["draws"].items():
            md = mt["draws"].get(d)
            if md is None:
                continue
            ran = set(dr["complete"]) | set(dr["no_level"]) | set(dr["unavailable"])
            out += [f"MISMATCH {name} draw {d}: arm {arm} in one source only"
                    for arm in sorted(ran ^ set(md["complete"]))]
            out += [f"MISMATCH {name} draw {d} {arm}: decisions.json {dr['complete'][arm]} vs markdown "
                    f"{md['complete'][arm]}" for arm in sorted(set(dr["complete"]) & set(md["complete"]))
                    if dr["complete"][arm] != md["complete"][arm]]
    return out


def combine_scorers(json_sc: dict | None, md_sc: dict | None, decisions) -> tuple[dict | None, list[str]]:
    """The per-arm pair counts the tables use, each at its target's selected level: decisions.json's "level", else the
    level the markdown names. Counts come from decisions.json where it holds that level, else from the markdown when
    the markdown is at that level (an older scorer wrote pair_counts at method and operation only; S6-SCORE-018, round
    7). An arm with neither keeps no counts: a TBD cell, and break-even undecided. Returns the counts and notes."""
    notes = []
    if json_sc is None:
        if md_sc is None:
            return None, notes
        for dg in decisions or []:                   # an older decisions.json: its level still decides
            mt, want = md_sc.get(dg["target"]), dg.get("level")
            if mt is not None and want and mt["level"] not in (None, want):
                notes.append(f"{dg['target']}: the markdown is at {mt['level']}, decisions.json at {want}: "
                             "its counts are not used")
                for dr in mt["draws"].values():
                    dr["no_level"], dr["complete"], dr["level"] = sorted(dr["complete"]), {}, want
                mt["level"] = want
        return md_sc, notes
    for name, tg in json_sc.items():
        mt = (md_sc or {}).get(name)
        for d, dr in sorted(tg["draws"].items()):
            if not dr["no_level"]:
                continue
            md = mt["draws"].get(d) if mt and mt["level"] == tg["level"] else None
            filled = [arm for arm in dr["no_level"] if md and arm in md["complete"]]
            for arm in filled:
                dr["complete"][arm] = md["complete"][arm]
            dr["no_level"] = [arm for arm in dr["no_level"] if arm not in filled]
            if filled:
                notes.append(f"{name} draw {d}: counts at {tg['level']} from the markdown ({', '.join(filled)})")
            if dr["no_level"]:
                notes.append(f"{name} draw {d}: no counts at {tg['level']} ({', '.join(dr['no_level'])})")
    return json_sc, notes


def table_targets(decisions, scorer: dict | None, only: list[str] | None) -> list[tuple[str, str, dict | None]]:
    """The targets the tables show, in order, as (name, CVE id, decision or None): decisions.json's; without it, the
    scorer markdown's (named by CVE id, as the runners name a target); without either, the protocol's schedule."""
    if decisions is not None:
        out = [(dg["target"], dg["cve"], dg) for dg in decisions]
    elif scorer:
        out = [(name, name if CVE_ID.fullmatch(name) else "", None) for name in scorer]
    else:
        out = [(name, cve, None) for name, cve in DEFAULT_SCHEDULE]
    return [tg for tg in out if not only or tg[0] in only]


def draws_table(decisions, scorer: dict | None, only: list[str] | None) -> tuple[list[str], list[str]]:
    """tab:apdx-draws, the draw records: per target and draw, the status, the offered summary and the record's note."""
    targets = table_targets(decisions, scorer, only)
    notes = [] if decisions is not None else ["no decisions.json: rows TBD"]
    out = [r"\begin{tabularx}{\linewidth}{ll|l|l|>{\raggedright\arraybackslash}X}", r"\toprule",
           r"\textbf{Target} & \textbf{Draw} & \textbf{Status} & \textbf{Offered summary} & \textbf{Note} \\",
           r"\midrule"]
    for name, cve, dec in targets:
        for d in DRAWS:
            r = None if dec is None else (dec.get("draws") or {}).get(str(d)) or (dec.get("draws") or {}).get(d)
            sd = (scorer or {}).get(name, {}).get("draws", {}).get(d, {})
            if r is None:
                cells = [tbd(f"decisions, {name} draw {d}")] * 3
            else:
                status = STATUS_WORDS.get(r.get("status"), tex(str(r.get("status"))))
                if r.get("status") is None:                  # a scheduled draw without a record
                    offered, note = "--", "--"
                elif "offer" in r or "offer" in sd:
                    offer = r.get("offer", sd.get("offer"))
                    if not offer:
                        offered = "none"
                    elif offer.get("source_cve"):       # the runners' schema: {"entry", "source_cve", ...}
                        offered = f"from {tex(offer['source_cve'])}" + (
                            rf" (\texttt{{{tex(str(offer['entry'])[:12])}}})" if offer.get("entry") else "")
                    else:                               # another shape (e.g. the development stand-ins)
                        offered = tex(", ".join(f"{k} {v}" for k, v in offer.items()))
                    note = tex(r.get("note", sd.get("note")) or "") or "--"
                else:
                    offered = tbd("decisions.json offer field")
                    note = tbd("decisions.json note field")
                cells = [status, offered, note]
            out.append(f"{tex(shown(name, cve))} & {d} & " + " & ".join(cells) + r" \\")
        out.append(r"\midrule")
    out[-1] = r"\bottomrule"
    out.append(r"\end{tabularx}")
    return out, notes


def heldout_table(decisions, scorer: dict | None, only: list[str] | None) -> tuple[list[str], list[str]]:
    """tab:main-table's tabular and the notes about missing pieces."""
    targets = table_targets(decisions, scorer, only)
    notes = []
    if decisions is None:
        notes.append("no decisions.json: " + ("targets and pair counts from the scorer's markdown, items and status TBD"
                                              if scorer else "columns from the protocol's schedule, cells TBD"))
    if scorer is None:
        notes.append("no per-arm pair counts (decisions.json or the scorer's markdown): TBD")

    def draw_of(dec, d):
        return None if dec is None else (dec.get("draws") or {}).get(str(d)) or (dec.get("draws") or {}).get(d)

    def arm_cell(name, d, arm):
        md = (scorer or {}).get(name, {}).get("draws", {}).get(d)
        if md is None:
            return tbd(f"scorer per-draw table, {name} draw {d}")
        if md["status"] == "no_query":
            return "not run"
        if arm in md.get("unavailable", ()):
            return "unavailable"                     # recorded, but the target cannot be scored (S6-SCORE-018)
        if arm in md.get("no_level", ()):
            return tbd(f"pair_counts lacks the level {md.get('level')}, {name} draw {d}")
        if not md["complete"] and not md.get("unavailable") and not md.get("no_level"):
            return tbd(f"no scored arms, {name} draw {d}")
        if arm not in md["complete"]:
            return "not run"
        k, n, u = md["complete"][arm]
        if not n:
            return "--"                              # ran, but no pair was scored: 0 of 0 is no count (S6-SCORE-019)
        return f"{k}/{n}" + (f" (+{u}?)" if u else "")

    def item_cell(name, dec, d, item):
        r = draw_of(dec, d)
        if r is None:
            return tbd(f"decisions, {name} draw {d}")
        items = r.get("items") or {}
        v = items.get(str(item), items.get(item))
        word = three(v)
        if item == 2 and v is True:
            fam = (scorer or {}).get(name, {}).get("pairs", {})
            word += " (" + ", ".join(FAMILY_WORDS.get(fam.get(p, ""), p) for p in r.get("repairs") or []) + ")"
        if item == 3 and v is False:
            silenced = sorted(set((r.get("silenced") or {}).get("method", []))
                              | set((r.get("silenced") or {}).get("operation", [])))
            word += f" ({len(silenced)} silenced)"
        return word

    def status_cell(name, dec, d):
        r = draw_of(dec, d)
        return tbd(f"decisions, {name} draw {d}") if r is None else STATUS_WORDS.get(r.get("status"), r.get("status"))

    n = len(targets)
    spec = "ll|" + "|".join(["cc"] * n)
    out = [r"\begin{tabular}{" + spec + "}", r"\toprule"]
    out.append(" & & " + " & ".join(
        rf"\multicolumn{{2}}{{c{'|' if j < n - 1 else ''}}}{{\textbf{{{tex(shown(name, cve))}"
        + (f" ({tex(cve)})" if cve else "") + "}}"
        for j, (name, cve, _) in enumerate(targets)) + r" \\")
    out.append(r" & \textbf{Arm or control} & " + " & ".join(r"\textbf{Draw 1} & \textbf{Draw 2}" for _ in targets)
               + r" \\")
    out.append(r"\midrule")

    def block(label: str, rows: list[tuple[str, list[str]]], shade: str | None = None):
        out.append(rf"\multirow{{{len(rows)}}}{{*}}{{\shortstack[l]{{{label}}}}}")
        for title, cells in rows:
            if shade and title == shade:
                out.append(rf" & \cellcolor{{oursrow}}{title} & " + " & ".join(rf"\cellcolor{{oursrow}}{c}"
                                                                              for c in cells) + r" \\")
            else:
                out.append(f" & {title} & " + " & ".join(cells) + r" \\")
        out.append(r"\midrule")

    block(r"Slot of the\\factored query",
          [(t, [arm_cell(name, d, a) for name, _, _ in targets for d in DRAWS]) for a, t in SLOT_ARMS], "Learned")
    block(r"End-to-end\\controls",
          [(t, [arm_cell(name, d, a) for name, _, _ in targets for d in DRAWS]) for a, t in CONTROL_ARMS])
    block(r"Success items\\(learned)",
          [(t, [item_cell(name, dec, d, k) for name, _, dec in targets for d in DRAWS])
           for k, t in [(1, "1: more pairs than each comparison"), (2, "2: transferred repair"),
                        (3, "3: no unsafe variant silenced")]])
    out.append(" & Draw status & " + " & ".join(status_cell(name, dec, d) for name, _, dec in targets for d in DRAWS)
               + r" \\")
    out += [r"\bottomrule", r"\end{tabular}"]
    return out, notes


# -- tab:rq1-variants: Protocol A under the label views -------------------------------------------------------------

def parse_replication_queries(text: str) -> dict[str, tuple[str, str, str]]:
    """The agreed-label rows of replication_queries.md's first method-level table: CVE or "Pooled" -> (false alarms,
    misses, balanced accuracy) as printed ("14 of 24", "13 of 32", "0.51")."""
    lines = text.splitlines()
    start = next((i for i, x in enumerate(lines) if x.strip() == "### Rule: method"), None)
    if start is None:
        return {}
    rows, _ = md_tables_after(lines, start + 1)
    head = rows[0] if rows else []
    out = {}
    for r in rows[1:]:
        rec = dict(zip(head, r))
        if {"False alarms on safe", "Misses on vulnerable", "Balanced accuracy"} <= set(rec):
            out[rec["Subject"]] = (rec["False alarms on safe"], rec["Misses on vulnerable"], rec["Balanced accuracy"])
    return out


def view_cells(c: dict | None) -> list[str] | None:
    """(false alarms, misses, balanced accuracy) cells from a confusion-count dict, errors shown apart."""
    if not c or "fp" not in c:
        return None
    fa = f"{c['fp']} of {c['fp'] + c['tn']}" + (f" (+{c['errors_safe']} err.)" if c.get("errors_safe") else "")
    miss = f"{c['fn']} of {c['tp'] + c['fn']}" + (f" (+{c['errors_unsafe']} err.)" if c.get("errors_unsafe") else "")
    ba = "--" if c.get("balanced_accuracy") is None else f"{c['balanced_accuracy']:.2f}"
    return [fa, miss, ba]


def rq1_table(summary, repq: dict) -> tuple[list[str], list[str]]:
    notes = []
    groups = ((summary or {}).get("protocol_a_label_views") or {}).get("groups") or {}
    rep = groups.get("replication")
    if summary is None:
        notes.append("no summary.json: CVE-label cells TBD")
    elif rep is None:
        notes.append("summary.json has no protocol_a_label_views.groups.replication: CVE-label cells TBD")
    out = [r"\begin{tabular}{lc|ccc|ccc}", r"\toprule",
           r" & & \multicolumn{3}{c|}{\textbf{CVE label}} & \multicolumn{3}{c}{\textbf{Both labels agree}} \\",
           r"\textbf{Subject} & \textbf{Queries} & \textbf{False alarms} & \textbf{Misses} & \textbf{Bal.\ acc.} & "
           r"\textbf{False alarms} & \textbf{Misses} & \textbf{Bal.\ acc.} \\", r"\midrule"]
    rows = [(name, cve, (rep or {}).get("subjects", {}).get(cve)) for name, cve in TABLE1_SUBJECTS]
    rows.append(("Pooled", "Pooled", (rep or {}).get("pooled")))
    for j, (name, key, s) in enumerate(rows):
        if j == len(rows) - 1:
            out.append(r"\midrule")
        queries = str(s["queries"]) if s and "queries" in s else tbd("summary.json queries")
        primary = view_cells((s or {}).get("label_cve")) or [tbd("summary.json label_cve")] * 3
        agreed = view_cells((s or {}).get("agreed"))
        if agreed is None and key in repq:
            agreed = list(repq[key])
            notes.append(f"{name}: agreed-label cells from replication_queries.md (summary.json lacks them)")
        elif agreed is not None and key in repq and tuple(agreed) != repq[key]:
            notes.append(f"{name}: summary.json's agreed cells {agreed} differ from replication_queries.md "
                         f"{list(repq[key])}; the table uses summary.json")
        agreed = agreed or [tbd("agreed-label cells")] * 3
        out.append(f"{tex(name)} & {queries} & " + " & ".join(primary + agreed) + r" \\")
    out += [r"\bottomrule", r"\end{tabular}"]
    return out, notes


# -- the ledger: Tables 9 and 10 -----------------------------------------------------------------------------------

def connect(path: Path | None):
    if not path or not path.is_file():
        return None
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def ledger_table(db, until: str | None) -> tuple[list[str], list[str], str | None]:
    """tab:apdx-ledger as scripts/usage_table.py computes it; the snapshot is the last invocation's start (SGT)."""
    if db is None:
        return ([r"\begin{tabular}{lllrrrr}", r"\toprule", r"\multicolumn{7}{c}{" + tbd("ledger") + r"} \\",
                 r"\bottomrule", r"\end{tabular}"], ["no ledger"], None)
    where, args = ("WHERE julianday(started_at) <= julianday(?)", [until]) if until else ("", [])
    rows = db.execute(f"""SELECT stage, harness, requested_model, COUNT(*), SUM(status = 'settled'),
                          SUM(status = 'unresolved'), SUM({TOKENS}), billing_channel FROM invocations {where}
                          GROUP BY stage, harness, requested_model, billing_channel ORDER BY MIN(started_at)""",
                      args).fetchall()
    last = db.execute(f"SELECT MAX(started_at) FROM invocations {where}", args).fetchone()[0]
    channels = sorted({r[7] for r in rows})
    out = [r"\begin{tabular}{lllrrrr}", r"\toprule",
           r"\textbf{Stage} & \textbf{Tool} & \textbf{Model} & \textbf{Calls} & \textbf{Settled} & "
           r"\textbf{Unresolved} & \textbf{Tokens (settled)} \\", r"\midrule"]
    for stage, cli, model, n, settled, unresolved, tokens, _ in rows:
        out.append(rf"{tex(stage)} & {tex(cli)} & \texttt{{{tex(model)}}} & {n} & {settled} & {unresolved} & "
                   rf"{tokens:,} \\")
    out += [r"\bottomrule", r"\end{tabular}"]
    snap = None
    if last:
        snap = datetime.fromisoformat(last).astimezone(SGT).strftime("%-d %B %Y, %H:%M SGT")
    return out, [f"billing channels: {', '.join(channels)}"], snap


def ledger_sums(db, sql_where: str, args: list) -> dict | None:
    """The selected rows' windows, settled tokens and agent time, and how many rows have not settled ("unresolved",
    "reserved"; their tokens are not known yet, and they are counted in no token sum)."""
    row = db.execute(f"""SELECT COUNT(*), SUM(CASE WHEN status = 'settled' THEN {TOKENS} ELSE 0 END),
                         SUM(status = 'unresolved'), SUM(status = 'reserved'),
                         SUM(CASE WHEN ended_at IS NOT NULL
                                  THEN (julianday(ended_at) - julianday(started_at)) * 86400 ELSE 0 END),
                         SUM(status IS NOT 'settled')
                         FROM invocations WHERE {sql_where}""", args).fetchone()
    return None if not row or not row[0] else {"windows": row[0], "tokens": row[1] or 0, "unresolved": row[2] or 0,
                                               "reserved": row[3] or 0, "agent_s": row[4] or 0.0,
                                               "unsettled": row[5] or 0}


def cost_cells(s: dict | None, what: str) -> list[str]:
    if s is None:
        return [tbd(what)] * 3
    open_rows = [f"+{s[k]} {w}" for k, w in (("unresolved", "unres."), ("reserved", "res.")) if s.get(k)]
    tokens = f"{s['tokens']:,}" + (f" ({', '.join(open_rows)})" if open_rows else "")
    return [str(s["windows"]), tokens, f"{s['agent_s'] / 3600:.2f}"]


def load_frozen(bundle: Path | None, schedules: list[Path]) -> tuple[tuple[dict, list[dict]] | None, list[str], dict]:
    """The exported draws' run ids, {(target, draw): {kind: [run ids]}}, from each draw's manifest.json "runs" (kinds:
    RUN_ROWS'), a manifest counting only if it still has the SHA-256 that its schedule's freeze.json holds; and the work
    kept apart, [{"what", "runs"}]: each cut draw (freeze.json "cut") and each draw of a superseded schedule
    (assembly.json "audit"). The schedules are BUNDLE's assembly.json "exported" ones (DATA_ROOT/data/stage6/<name>,
    their freeze.json checked against its hashes) and SCHEDULES. Returns (None without either, notes, inputs)."""
    notes, inputs, roots, assembly = [], {}, list(schedules), None
    if bundle is not None:
        assembly = read_json(bundle / "assembly.json")
        inputs["assembly.json"] = (str(bundle / "assembly.json"), sha(bundle / "assembly.json"))
        if assembly is None:
            notes.append(f"{bundle} holds no assembly.json: pass its schedules with --schedule")
        for e in (assembly or {}).get("exported") or []:
            root = DATA_ROOT / "data" / "stage6" / e["schedule"]
            if full_sha(root / "freeze.json") != e.get("freeze_sha256"):
                notes.append(f"{e['schedule']}: freeze.json differs from the hash in assembly.json")
            roots.append(root)
    if not roots:
        return None, notes, inputs
    draws, apart = {}, []
    for root in roots:
        freeze = read_json(root / "freeze.json")
        inputs[f"{root.name} freeze.json"] = (str(root / "freeze.json"), sha(root / "freeze.json"))
        if freeze is None:
            notes.append(f"{root}: no freeze.json, its draws left out")
            continue
        for label, v in freeze["draws"].items():
            r = v["record"]
            manifest = root / f"{r['cve']}-d{r['draw']}" / "manifest.json"
            if full_sha(manifest) != v["manifest"]:
                notes.append(f"{root.name}, {label}: manifest.json missing or changed since the freeze, left out")
                continue
            kinds = defaultdict(list)
            for key, run in (json.loads(manifest.read_text()).get("runs") or {}).items():
                kinds[key.split(":", 1)[0]].append(run)
            draws[(r["target"], int(r["draw"]))] = dict(kinds)
        apart += [{"what": f"cut: {c['label']}", "target": c.get("target"), "draw": c.get("draw"),
                   "runs": sorted(c.get("runs") or {})} for c in freeze.get("cut") or []]
    for s in ((assembly or {}).get("audit") or {}).get("superseded") or []:
        apart += [{"what": f"superseded: {d['label']}", "target": s.get("target"), "runs": sorted(d.get("runs") or {})}
                  for d in s.get("draws") or []]
    return (draws, apart), notes, inputs


def costs_table(db, batch: Path | None, targets: list[tuple[str, str]], frozen: tuple[dict, list[dict]] | None,
                scorer: dict | None) -> tuple[list[str], list[str]]:
    """tab:apdx-costs: each fit's construction (its attempts' runs in BATCH), each exported target's runs by kind, with
    scratch per draw, from the frozen run ids (load_frozen), the work kept apart, and each fit's break-even."""
    notes = []
    out = [r"\begin{tabular}{l|ccc}", r"\toprule",
           r"\textbf{Item} & \textbf{Agent windows} & \textbf{Tokens (settled)} & \textbf{Agent time (h)} \\",
           r"\midrule"]
    fits: dict[int, list[str]] = defaultdict(list)
    attempts = batch / "attempts.jsonl" if batch else None
    if attempts and attempts.is_file():
        for line in attempts.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                fits[int(r["fit"])] += [x for x in r.get("runs", []) if x not in fits[int(r["fit"])]]
    else:
        notes.append("no library batch: construction rows TBD")
    construction = {}
    for k in (1, 2):
        s = None
        if db is not None and fits.get(k):
            marks = ",".join("?" * len(fits[k]))
            s = ledger_sums(db, f"run_id IN ({marks})", fits[k])
        construction[k] = s
        out.append(f"Library construction, fit {k} & " + " & ".join(cost_cells(s, f"library fit {k}")) + r" \\")
    out.append(r"\midrule")
    draws, apart = frozen if frozen else ({}, [])
    if frozen is None:
        notes.append("no frozen draws (--bundle or --schedule): target rows TBD")

    def runs_cells(ids: list[str] | None, what: str) -> tuple[list[str], dict | None]:
        if ids is None:
            return [tbd(what)] * 3, None
        if not ids:
            return ["not run"] * 3, None
        s = ledger_sums(db, f"run_id IN ({','.join('?' * len(ids))})", ids) if db is not None else None
        return cost_cells(s, f"ledger rows of {what}"), s

    scratch = {}                                      # (target, draw) -> the draw's scratch usage, or None
    # A frozen draw (its manifest hash-checked, complete, not cut) whose manifest lists no scratch run never started
    # scratch (e.g. the factoring was rejected): a measured zero, never missing usage (S6-PL-008, round 6).
    zero = {"windows": 0, "tokens": 0, "unresolved": 0, "reserved": 0, "agent_s": 0.0, "unsettled": 0}
    for name, cve in targets:
        mine = {k: runs for (t, k), runs in draws.items() if t in (name, cve)}
        for title, kind in RUN_ROWS:
            if kind == "scratch" and mine:
                for k in sorted(mine):
                    ids = mine[k].get(kind, [])
                    cells, usage = runs_cells(ids, f"{name} scratch, draw {k}")
                    scratch[(name, k)] = usage if ids else dict(zero)
                    out.append(f"{tex(shown(name, cve))}: {title}, draw {k} (fit {k}) & " + " & ".join(cells)
                               + r" \\")
                continue
            ids = [i for k in sorted(mine) for i in mine[k].get(kind, [])] if mine else None
            cells, _ = runs_cells(ids, f"{name} {title}")
            out.append(f"{tex(shown(name, cve))}: {title} & " + " & ".join(cells) + r" \\")
        out.append(r"\midrule")
    if frozen is not None:
        for item in apart:
            name = PUBLIC_NAMES.get(item.get("target") or "", item.get("target") or "")
            cells, _ = runs_cells(item["runs"], item["what"])
            out.append(f"Kept apart, {tex(item['what'].replace(item.get('target') or '', name).strip())} & "
                       + " & ".join(cells) + r" \\")
        if not apart:
            out.append(r"Kept apart (cut draws, superseded schedules) & \multicolumn{3}{c}{none} \\")
        out.append(r"\midrule")
    # Break-even, per fit (protocol v2.3 section 4, stage6 347d7c5 and 2013365; pre-launch review S6-PL-008, rounds 2
    # and 3): fit k's construction tokens divided by the mean per-target token saving against scratch in draw k (the
    # draw that uses fit k), over the eligible targets; a saving is the draw's scratch tokens (by its frozen run ids)
    # minus the method's own per-target windows, none (the QLCoder run and the factoring are shared and count for
    # neither).
    # Eligibility is decided once per target, across its comparable draws (learned and scratch both scored there on at
    # least one pair; 0 of 0 is no tie): learned ties or beats scratch on complete pairs, even with each unknown scratch
    # pair complete (S6-SCORE-019), in each such draw and in at least one. A target below scratch in one comparable draw
    # is ineligible for both fits, and a terminally unavailable target has no comparable draw (round 4). A fit's mean
    # leaves out the targets whose draw k was cut (terminal, kept apart). "no break-even" when no target is eligible,
    # "no break-even (not comparable)" when no target has a comparable draw (or, for one fit, no eligible target has
    # its draw), and undecided (TBD with the reason) while a comparison could still change eligibility: unknown pairs
    # that could put scratch ahead, counts missing at the selected level (S6-SCORE-018), or a scheduled draw without a
    # record that was not cut. TBD otherwise only for missing inputs (no per-draw scores, no frozen draws, no
    # construction cost, no ledger rows for a counted scratch run) and, for one fit, while a ledger row behind its
    # construction cost or its counted savings has not settled ("usage unresolved"; round 5).
    def versus_scratch(name: str) -> dict[int, tuple[bool | None, str | None]]:
        """Per draw where learned and scratch were both scored on at least one pair: (True, None) if learned ties or
        beats scratch even with each unknown scratch pair complete; (False, None) if learned is below scratch even
        with each unknown learned pair complete; else (None, why). A terminally unavailable target has none."""
        out = {}
        if (scorer or {}).get(name, {}).get("unavailable"):
            return out
        for k, dr in (scorer or {}).get(name, {}).get("draws", {}).items():
            arms = {**dr["complete"], **dict.fromkeys(dr.get("no_level", ()))}
            if "learned" not in arms or "scratch" not in arms:
                continue                             # not both ran
            lv, sv = arms["learned"], arms["scratch"]
            if (lv is not None and not lv[1]) or (sv is not None and not sv[1]):
                continue                             # no pair scored: not comparable
            if lv is None or sv is None:
                out[int(k)] = (None, "no counts at the selected level")
                continue
            (lc, _, lu), (sc, _, su) = lv, sv
            out[int(k)] = ((True, None) if lc >= sc + su else (False, None) if lc + lu < sc
                           else (None, "unknown pairs could put scratch ahead"))
        return out

    cut = {(item.get("target"), item.get("draw")) for item in apart if item["what"].startswith("cut:")}
    cve_of = dict(targets)

    def is_cut(name: str, k: int) -> bool:
        return (name, k) in cut or (cve_of.get(name), k) in cut

    def eligibility(name: str) -> tuple[bool | None, str]:
        """Whether NAME is eligible, decided once across its comparable draws: False if it is terminally unavailable
        (no comparable draw) or learned is below scratch in one of them; None (undecided) if a comparison is
        undecided, or a scheduled draw has no record and was not cut; True if it ties or beats scratch in each and
        there is at least one; with the reason."""
        tg = (scorer or {}).get(name, {})
        if tg.get("unavailable"):
            return False, f"no comparable draw (unavailable: {tg['unavailable']})"
        vs = versus_scratch(name)
        if below := [k for k, (v, _) in sorted(vs.items()) if v is False]:
            return False, f"learned below scratch in draw {', '.join(map(str, below))}"
        if pending := [int(k) for k, dr in sorted(tg.get("draws", {}).items())
                       if dr.get("status") is None and not is_cut(name, int(k))]:
            return None, f"draw {', '.join(map(str, pending))} has no record yet"
        if not vs:
            return False, "not comparable (no draw with both learned and scratch scored on a pair)"
        if undecided := sorted({why for v, why in vs.values() if v is None}):
            return None, "; ".join(undecided)
        return True, f"ties or beats scratch in draw {', '.join(map(str, sorted(vs)))}"

    def fit_cell(k: int, built: dict, eligible: list[str]) -> str:
        counted = [name for name in eligible if not is_cut(name, k)]          # a cut draw k saves nothing for fit k
        if not counted:
            return "no break-even (not comparable)"
        if any(scratch.get((name, k)) is None for name in counted):
            return tbd(f"the ledger rows of the eligible targets' scratch runs in draw {k}")
        # every row behind the fit's construction cost and its counted savings must have settled (S6-PL-008, round 5)
        open_rows = built["unsettled"] + sum(scratch[(name, k)]["unsettled"] for name in counted)
        if open_rows:
            notes.append(f"fit {k}: {open_rows} ledger row(s) of its construction or counted scratch not settled")
            return tbd(f"fit {k}: usage unresolved") + " (usage unresolved)"
        mean = sum(scratch[(name, k)]["tokens"] for name in counted) / len(counted)
        if mean <= 0:
            return "no break-even (no saving)"
        over = "" if len(counted) == len(targets) else " (over " + ", ".join(
            tex(shown(n, c)) for n, c in targets if n in counted) + ")"
        return f"{built['tokens'] / mean:.1f}{over}"

    missing = [name for name, _ in targets if not (scorer or {}).get(name, {}).get("draws")]
    if frozen is None or missing or not targets:
        cell = tbd("frozen run ids of the draws and per-draw scores")
        notes.append("break-even: " + ("; ".join(f"{n}: per-draw scores missing" for n in missing)
                                       or "no frozen draws"))
    else:
        decided = {name: eligibility(name) for name, _ in targets}
        notes.append("break-even eligibility: " + "; ".join(f"{n}: {why}" for n, (_, why) in decided.items()))
        eligible = [n for n, (v, _) in decided.items() if v is True]
        if undecided := sorted({why for v, why in decided.values() if v is None}):
            why = "; ".join(undecided)
            cell = tbd(f"break-even undecided: {why}") + f" (undecided: {tex(why)})"
        elif not any(versus_scratch(n) for n in decided):
            cell = "no break-even (not comparable)"
        elif not eligible:
            cell = "no break-even"
        else:
            cell = "; ".join(f"fit {k}: " + (fit_cell(k, construction[k], eligible) if construction.get(k)
                                             else tbd(f"construction cost of fit {k}")) for k in (1, 2))
    out.append(r"The method's own windows per target & \multicolumn{3}{c}{none: offer and install are scripts} \\")
    out += [r"Break-even number of targets (tokens) & \multicolumn{3}{c}{" + cell + r"} \\", r"\bottomrule",
            r"\end{tabular}"]
    return out, notes


# -- Section 4.4: the frozen library fits -----------------------------------------------------------------------------

def operation_words(op: dict | None) -> str:
    """A protected operation {type, member, operand} as code: a constructor as `new T(Operand)`."""
    call = f"new {op['type']}" if op.get("member") == "<init>" else f"{op['type']}.{op['member']}"
    return rf"\texttt{{{tex(call)}({tex(op.get('operand') or '')})}}"


def gate_words(gate: str, c: dict, s: dict) -> str:
    """Why an attempt fails GATE (its criteria entry C), from its summary S: A1 from the source query's verdicts on
    its own pair and the removal test; A2 and A3 from the entry's form scorecard; A4 from its pairs over the built-in
    rule. Other reasons as recorded."""
    forms = (s.get("scorecard") or {}).get("forms") or {}
    if gate == "A1":
        p, words = c.get("predictions") or {}, []
        if p.get("reference-fixed") is True:
            words.append("fixed version alerts")
        if p.get("reference-vulnerable") is False:
            words.append("vulnerable version quiet")
        if (c.get("removal") or {}).get("result") == "inert":
            words.append("summary inert")
    elif gate in ("A2", "A3"):
        must = gate == "A2"            # A2: a sink that must alert stays quiet; A3: one that must stay quiet alerts
        n = sum(1 for f in forms.values() if f.get("applicable") and any(
            x.get("must_alert") is must and x.get("alerted") is not must for x in f.get("sinks") or []))
        words = [f"{n} {'broken' if must else 'kept'} form{'s' * (n != 1)} {'quiet' if must else 'alerting'}"]
    else:
        words = ["no pair beyond the built-in rule"] if (c.get("pairs_over_builtin") or 0) < 1 else []
    return "; ".join(words) or tex("; ".join(c.get("why") or []))


def attempt_outcome(s: dict | None, admitted: bool, why: list[str]) -> str:
    """An attempt's outcome in words: admitted; the gates it fails, each with its reason; or no usable program, with
    the stage at which its lifts failed."""
    if admitted:
        return "admitted"
    if s is None:
        return tbd("the attempt's summary.json")
    if s.get("fixture") and not s["fixture"].get("usable"):
        stages = sorted({str(x.get("stage")) for x in s.get("lifts") or [] if not x.get("usable")})
        return "no usable program (" + ", ".join(tex(st.replace("_", " ")) for st in stages) + ")"
    failed = [g for g in ("A1", "A2", "A3", "A4") if ((s.get("criteria") or {}).get(g) or {}).get("ok") is False]
    return "; ".join(f"{g}: {gate_words(g, s['criteria'][g], s)}" for g in failed) or tex("; ".join(why))


def library_table(fits: dict[int, dict | None], batch: Path | None) -> tuple[list[str], list[str], str]:
    """tab:library (Section 4.4): per source and fit, the outcome, the final summary's forms and pairs against
    CodeQL's built-in rule on the source's program, and the attempt's agent windows and tokens (LIBRARY.json's "cost"
    per run); then each fit's admitted sources and totals, and the protected operations with the rule that accepted
    them. Returns the tabular, notes and a digest of the summaries read."""
    notes, rows, read = [], [], []
    for k, lib in sorted(fits.items()):
        if lib is None:
            notes.append(f"no LIBRARY.json for fit {k}: its rows TBD")
            continue
        admitted = {e["attempt"] for e in lib.get("entries") or []}
        why = {r["attempt"]: r.get("why") or [] for r in lib.get("rejected") or []}
        runs = (lib.get("cost") or {}).get("runs") or {}
        for attempt in lib.get("attempts") or []:
            path = batch / "entries" / attempt / "summary.json" if batch else None
            s = read_json(path)
            read.append(path.read_text() if s is not None else "")
            own = [r for name, r in runs.items() if name.startswith(f"l-{attempt}-")]
            windows, tokens = sum(r.get("invocations", 0) for r in own), sum(r["tokens"]["total"] for r in own)
            if s is not None and (s.get("tokens") or {}).get("total", {}).get("total") not in (None, tokens):
                notes.append(f"{attempt}: tokens {tokens} in LIBRARY.json, {s['tokens']['total']['total']} in its "
                             "summary.json")
            cve = (s or {}).get("source_cve") or attempt.rsplit("-fit", 1)[0]
            rows.append({"cve": cve, "fit": k, "attempt": attempt, "s": s, "windows": windows, "tokens": tokens,
                         "outcome": attempt_outcome(s, attempt in admitted, why.get(attempt, []))})
        total = lib.get("cost") or {}
        if (total.get("invocations"), (total.get("total") or {}).get("total")) != (
                sum(r["windows"] for r in rows if r["fit"] == k), sum(r["tokens"] for r in rows if r["fit"] == k)):
            notes.append(f"fit {k}: the attempts' windows or tokens do not add up to LIBRARY.json's cost")

    def score(card: dict | None, what: str) -> str:
        if not card:
            return "--"
        if what == "forms":
            return f"{card['forms_right']}/{card['forms_applicable']}"
        return f"{card['pairs_right']}/{card['pairs_total']}"

    out = [r"\begin{tabularx}{\linewidth}{@{}lc>{\raggedright\arraybackslash}Xccccrr@{}}", r"\toprule",
           r" & & & \multicolumn{2}{c}{\textbf{Forms right}} & \multicolumn{2}{c}{\textbf{Pairs complete}} & & \\",
           r"\cmidrule(lr){4-5}\cmidrule(lr){6-7}",
           r"\textbf{Source} & \textbf{Fit} & \textbf{Outcome} & \textbf{Summary} & \textbf{Built-in} & "
           r"\textbf{Summary} & \textbf{Built-in} & \textbf{Windows} & \textbf{Tokens} \\", r"\midrule"]
    if not rows:
        out.append(r"\multicolumn{9}{c}{" + tbd("library fits: LIBRARY.json and summary.json") + r"} \\")
    for cve in sorted({r["cve"] for r in rows}):
        group = sorted((r for r in rows if r["cve"] == cve), key=lambda r: r["fit"])
        for i, r in enumerate(group):
            label = tex(PUBLIC_NAMES.get(cve, cve)) if i == 0 else rf"{{\scriptsize {tex(cve)}}}" if i == 1 else ""
            card, built = (r["s"] or {}).get("scorecard"), (r["s"] or {}).get("builtin")
            out.append(f"{label} & {r['fit']} & {r['outcome']} & {score(card, 'forms')} & {score(built, 'forms')} & "
                       f"{score(card, 'pairs')} & {score(built, 'pairs')} & {r['windows']} & {r['tokens']:,} \\\\")
        out.append(r"\midrule")
    for k, lib in sorted(fits.items()):
        if lib is None:
            continue
        names = [tex(PUBLIC_NAMES.get(e["source_cve"], e["source_cve"])) for e in lib.get("entries") or []]
        admits = ("admits " + (" and ".join(names) if len(names) < 3 else ", ".join(names[:-1]) + " and " + names[-1])
                  if names else "admits none")
        cost = lib.get("cost") or {}
        first = "All attempts" if k == min(fits) else ""
        out.append(f"{first} & {k} & {admits} & & & & & {cost.get('invocations', 0)} & "
                   f"{(cost.get('total') or {}).get('total', 0):,} \\\\")
    ops = sorted({(operation_words(r["s"]["operation"]), r["s"].get("operation_rule") or "none recorded")
                  for r in rows if r["s"] and r["s"].get("operation")})
    if ops:
        out.append(r"\midrule")
        out.append(r"\multicolumn{9}{@{}>{\raggedright\arraybackslash}p{\linewidth}@{}}{Protected operation and the "
                   r"rule that accepted it, for each attempt with a "
                   r"usable program: " + "; ".join(f"{op}, {tex(rule)}" for op, rule in ops) + r".} \\")
    out += [r"\bottomrule", r"\end{tabularx}"]
    return out, notes, text_sha("".join(read))


# -- main -------------------------------------------------------------------------------------------------------------

def write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--decisions", type=Path)
    ap.add_argument("--scorer-md", type=Path)
    ap.add_argument("--summary", type=Path, default=DEFAULTS["summary"])
    ap.add_argument("--replication-queries", type=Path, default=DEFAULTS["replication_queries"])
    ap.add_argument("--ledger", type=Path, default=DEFAULTS["ledger"])
    ap.add_argument("--until", type=utc_instant,
                    help="ledger rows started at or before this ISO time only (the ledger table; no offset: "
                         "Singapore time)")
    ap.add_argument("--bundle", type=Path,
                    help="the assembled export (lwt.stage6_target assemble): its assembly.json names the exported "
                         "schedules, the cut draws and the superseded schedules; decisions.json and report.md in it "
                         "are the defaults of --decisions and --scorer-md")
    ap.add_argument("--schedule", type=Path, action="append", default=[],
                    help="an exported schedule's folder (freeze.json, <CVE>-d<k>/manifest.json), for an export "
                         "without assembly.json (e.g. a dry run); repeatable")
    ap.add_argument("--library-batch", type=Path, default=DEFAULTS["library_batch"],
                    help="library batch folder with attempts.jsonl (the costs and library tables)")
    ap.add_argument("--library-record", type=Path, default=DEFAULTS["library_record"],
                    help="the frozen fits' records: fit1/LIBRARY.json, fit2/LIBRARY.json (the library table)")
    ap.add_argument("--target", action="append", help="only these targets of decisions.json, in their order")
    ap.add_argument("--out", type=Path, default=HERE)
    ap.add_argument("--allow-uncommitted", action="store_true",
                    help="read inputs in a git worktree from the working copy, committed or not (previews only)")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    if a.bundle is not None:
        a.decisions = a.decisions or a.bundle / "decisions.json"
        a.scorer_md = a.scorer_md or a.bundle / "report.md"

    loaded = {name: load_text(getattr(a, name), a.allow_uncommitted)
              for name in ("decisions", "scorer_md", "summary", "replication_queries")}
    text = {name: v[0] for name, v in loaded.items()}
    inputs = {name: (v[1], text_sha(v[0])) for name, v in loaded.items()}
    about_notes = {name: v[2] for name, v in loaded.items() if v[2]}
    about = lambda *names: [about_notes[n] for n in names if n in about_notes]
    decisions = json.loads(text["decisions"]) if text["decisions"] else None
    # Per-arm pair counts and pair families: from decisions.json ("pair_families"; each draw's "pair_counts",
    # "offer", "note") at each target's selected level. The scorer's markdown, at that level, supplies what
    # decisions.json lacks (all counts, with a warning, or those at a level an older scorer did not write); otherwise
    # it is a cross-check.
    json_scorer = scorer_from_decisions(decisions)
    md_scorer = parse_scorer_md(text["scorer_md"]) if text["scorer_md"] else None
    if json_scorer is not None and md_scorer is not None:
        diffs = compare_sources(json_scorer, md_scorer)
        if diffs:
            about_notes["markdown_check"] = "markdown cross-check: " + "; ".join(diffs)
    elif json_scorer is None and md_scorer is not None:
        warning = ("per-arm pair counts and pair families parsed from the scorer's markdown (fallback): "
                   + ("this decisions.json has no pair_families or pair_counts" if decisions is not None
                      else "no decisions.json"))
        print(f"make_tables.py: warning: {warning}", file=sys.stderr)
        about_notes["markdown_fallback"] = warning
    scorer, level_notes = combine_scorers(json_scorer, md_scorer, decisions)
    if level_notes:
        about_notes["levels"] = "levels: " + "; ".join(level_notes)
    shown_targets = table_targets(decisions, scorer, a.target)
    summary = json.loads(text["summary"]) if text["summary"] else None
    repq = parse_replication_queries(text["replication_queries"]) if text["replication_queries"] else {}
    db = connect(a.ledger)

    body, notes = rq1_table(summary, repq)
    write(a.out / "tab_rq1_variants.tex", header("tab:rq1-variants",
                                                 {k: inputs[k] for k in ("summary", "replication_queries")},
                                                 about("summary", "replication_queries") + notes) + body)
    body, notes = heldout_table(decisions, scorer, a.target)
    write(a.out / "tab_heldout_pairs.tex", header("tab:main-table", {k: inputs[k] for k in ("decisions", "scorer_md")},
                                                  about("decisions", "scorer_md", "markdown_fallback", "markdown_check",
                                                        "levels") + notes) + body)
    body, notes = draws_table(decisions, scorer, a.target)
    write(a.out / "tab_heldout_draws.tex", header("tab:apdx-draws", {k: inputs[k] for k in ("decisions",
                                                                                            "scorer_md")},
                                                  about("decisions", "scorer_md", "markdown_fallback") + notes) + body)
    targets = [(name, cve) for name, cve, _ in shown_targets]
    frozen, frozen_notes, frozen_inputs = load_frozen(a.bundle, a.schedule)
    body, notes = costs_table(db, a.library_batch, targets, frozen, scorer)
    attempts = a.library_batch / "attempts.jsonl" if a.library_batch else None
    write(a.out / "tab_costs.tex", header("tab:apdx-costs", {"ledger": (str(a.ledger), sha(a.ledger)),
                                                             "library_batch": (str(attempts), sha(attempts)),
                                                             "decisions": inputs["decisions"],
                                                             "scorer_md": inputs["scorer_md"], **frozen_inputs},
                                          about("levels") + frozen_notes + notes) + body)
    body, notes, snap = ledger_table(db, a.until)
    write(a.out / "tab_ledger.tex", header("tab:apdx-ledger", {"ledger": (str(a.ledger), sha(a.ledger))},
                                           notes + [f"until: {a.until or 'now'}"]) + body)
    records = {k: load_text(a.library_record / f"fit{k}" / "LIBRARY.json" if a.library_record else None,
                            a.allow_uncommitted) for k in (1, 2)}
    body, notes, summaries = library_table({k: json.loads(v[0]) if v[0] else None for k, v in records.items()},
                                           a.library_batch)
    sources = {f"fit{k} LIBRARY.json": (v[1], text_sha(v[0])) for k, v in records.items()}
    sources["summaries"] = (f"{a.library_batch}/entries/<attempt>/summary.json", summaries)
    write(a.out / "tab_library.tex", header("tab:library", sources, [v[2] for v in records.values() if v[2]] + notes)
          + body)
    now = datetime.now(SGT).strftime("%-d %B %Y, %H:%M SGT")
    levels = sorted({((scorer or {}).get(name) or {}).get("level") or (dg or {}).get("level") or "method"
                     for name, _, dg in shown_targets}) or ["method"]     # the protocol's primary level by default
    level_words = (LEVEL_WORDS.get(levels[0], tex(levels[0])) if len(levels) == 1
                   else "mixed levels (see the table files)")
    write(a.out / "meta.tex", header("meta", {}, []) + [
        rf"\providecommand{{\TablesGenerated}}{{{now}}}",
        rf"\providecommand{{\HeldoutLevel}}{{{level_words}}}",
        rf"\providecommand{{\LedgerSnapshot}}{{{snap if snap else tbd('ledger snapshot')}}}"])
    print(json.dumps({"out": str(a.out), "inputs": {k: v[0] for k, v in inputs.items()}, "ledger": sha(a.ledger),
                      "ledger_snapshot": snap, "notes": list(about_notes.values())}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
