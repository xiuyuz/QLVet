"""The switch records of the Stage 6 protocol, §3, as amended by D-073 (amendment 2): whether a scheduled target
qualifies to be scored.

    python scripts/stage6_switch.py --cve CVE [--cve CVE ...] [--at ISO_TIME]

§3: "The databases goomph's primary decision needs are frozen as a list (its reference pair, the fixed-base anchor and
its one-edit twins, T04 and T04B); if one of them is missing on Fri 27 Nov 12:00, karaf (CVE-2022-22932) replaces
goomph; an optional family that fails is recorded on its own. A variant whose compile verdict is `unverified` ...
counts as missing for this rule." Amendment 2 applies the list to every scheduled target alike (mpxj, goomph and
karaf): a target qualifies, and is scored, when none of its required rows is missing at the cutoff (Fri 27 Nov 12:00;
since D-074, the time the records are made, --at). No target replaces another, so karaf no longer depends on goomph's
absence. A target that does not qualify is not scored, and its schedule's work stays in the assembly's audit
(lwt.stage6_target assemble).

A required row is missing when the CVE's records are not published (a preparation marker exists,
lwt.challenges.require_published), when it has no usable database (none recorded, or its cache entry is gone), when its
compile verdict is "unverified", "new" or "failed", or missing (target preparation records one for every row), or when
it could not be generated. Build status alone decides: no label, prediction or result is read, and the evaluator's
spec only names the optional rows when it loads (review S6-SCORE-016). The optional rows are the published rows
outside the required list, each recorded with why it would count as missing.

Each CVE's record goes to $LWT_DATA_ROOT/data/stage6/switch/<CVE>-<cutoff>.json: the decision ("qualifies" or "does
not qualify"), the rows with their reasons, the optional rows and the manifests' digests, with the cutoff it is for
(`at`, from --at, default now; named in Singapore time, so one instant has one record) apart from when the records
were read (`observed`). It is written once: a repeat for a decided cutoff, found by its name or, for an earlier
writer's record, by the instant it stores, prints the saved decision without reading the current records, and changes
nothing (review S6-SCORE-014). One line is printed per CVE.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from lwt.challenges import PREPARERS, challenge_id, plan, plan_twins, preparing, spec_for
from lwt.config import LwtPaths
from lwt.provenance import file_sha256

# Frozen with the protocol (§3): the rows a target's primary decision needs, goomph's in §3 and every target's since
# D-073 (amendment 2). (kind, base, family): "reference" is the subject's own database of that version; "challenge" a
# generated variant, found by its id.
REQUIRED = (("reference", "vulnerable", None), ("reference", "fixed", None),
            ("challenge", "fixed", "T00"), ("challenge", "fixed", "T07F"), ("challenge", "fixed", "T08F"),
            ("challenge", "fixed", "T09F"), ("challenge", "fixed", "T04"), ("challenge", "fixed", "T04B"))
UNUSABLE = ("unverified", "new", "failed")             # compile verdicts that count as missing
STUDY_TZ = ZoneInfo("Asia/Singapore")                  # a cutoff is named in the study's time (review S6-SCORE-014)


def _json_or(default: dict, path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return default


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def _database(db: str | None) -> str | None:
    """Why the database at DB (a "<key>/db" path) is not usable, or None if it is."""
    if not db:
        return "no database"
    return None if (Path(db).parent / "LWT_DB.json").is_file() else f"its database's cache entry is gone ({db})"


def created(db: str | None) -> datetime | None:
    """When CodeQL built the database at DB (its codeql-database.yml's creationTime), if it says."""
    yml = Path(db) / "codeql-database.yml" if db else None
    for line in yml.read_text().splitlines() if yml and yml.is_file() else []:
        if line.strip().startswith("creationTime:"):
            return datetime.fromisoformat(line.split(":", 1)[1].strip())
    return None


def late(published: str | None, db: str | None, at: datetime) -> list[str]:
    """Why a record was not ready at the cutoff AT: its recorded publication time (`published`, which the drivers
    write), or for an earlier record its database's build time, is after AT or unknown (review S6-PL-004)."""
    when = _instant(published) if published else created(db)
    if when is None:
        return ["no recorded publication time"]
    when_sgt = when.astimezone(STUDY_TZ).isoformat(timespec="seconds")
    return [f"published after the cutoff ({when_sgt})"] if when > at else []


def row_status(row: dict | None, at: datetime | None = None) -> list[str]:
    """Why a challenge's database record (a <CVE>.dbs.jsonl or <CVE>.twins.dbs.jsonl row) counts as missing at the
    cutoff AT; [] if it does not."""
    if row is None:
        return ["no database record"]
    if row.get("error_kind") == "generation":
        return [f"could not be generated: {row.get('error', '')}"]
    why = []
    verdict = (row.get("compile") or {}).get("status")
    if verdict in UNUSABLE:
        why.append(f"compile verdict {verdict}")
    elif verdict is None:              # target preparation records one for every row (T00: "inherited")
        why.append("no compile verdict recorded")
    if (missing := _database(row.get("db"))) is not None:
        why.append(missing + (f" ({row['error_kind']}: {row.get('error', '')})" if row.get("error_kind") else ""))
    elif at is not None:
        why += late(row.get("published"), row.get("db"), at)
    return why


def decide(paths, cve: str, at: datetime) -> dict:
    """Whether CVE qualifies at AT (§3's list, every target alike since D-073's amendment 2), from its published
    records."""
    root = paths.data / "data" / "challenges"
    manifests = {"subject": paths.data / "data" / "subjects" / "manifests" / f"{cve}.json",
                 **{name: root / f"{cve}.{name}.jsonl" for name in ("public", "dbs", "twins.public", "twins.dbs")}}
    published, refusal = True, None                   # a preparation in progress at the cutoff: not published
    for writer in PREPARERS:
        if (marker := preparing(root, cve, writer)).exists():
            started = _instant(_json_or({}, marker).get("started"))
            if started is None or started <= at:      # one begun after the cutoff leaves the rows to their times
                published, refusal = False, f"preparation in progress or interrupted ({marker})"
    rows = {r["challenge_id"]: r for name in ("dbs", "twins.dbs") for r in _jsonl(manifests[name])}
    subject = json.loads(manifests["subject"].read_text()) if manifests["subject"].exists() else {}
    required = []
    for kind, base, family in REQUIRED:
        if kind == "reference":
            db = subject.get(f"{base}_db")
            why = [m] if (m := _database(db)) else late(subject.get("published"), db, at)
            entry = {"row": f"reference {base}", "db": db}
        else:
            cid = challenge_id(cve, base, family)
            why, entry = row_status(rows.get(cid), at), {"row": f"{family} on {base}", "challenge_id": cid}
        if not published:
            why = [f"not published: {refusal}", *why]
        required.append({**entry, "missing": bool(why), "why": why})
    try:                                              # names only: nothing above depends on the spec
        spec = spec_for(cve, paths.private_evaluation)
        names = {ch.challenge_id: f"{ch.family} on {ch.base}" for ch in [*plan(spec), *plan_twins(spec)]}
        optional_note = None
    except Exception as e:                            # e.g. an unfinished registry spec, even one that does not parse
        names, optional_note = {}, f"no spec, so the optional rows are named by challenge id ({type(e).__name__}: {e})"
    needed = {challenge_id(cve, b, f) for k, b, f in REQUIRED if k == "challenge"}
    optional = [{"row": names.get(cid, cid), "challenge_id": cid, "why": row_status(row, at)}
                for cid, row in rows.items() if cid not in needed]
    missing = [r for r in required if r["missing"]]
    return {"cve": cve, "at": at.isoformat(timespec="seconds"),
            "observed": datetime.now(STUDY_TZ).isoformat(timespec="seconds"),
            "rule": "docs/STAGE6_PROTOCOL.md §3 (frozen list), applied to every target by D-073 (amendment 2)",
            "decision": "does not qualify" if missing else "qualifies",
            "published": published, "required": required, "missing": missing,
            "optional": optional, "optional_failed": [r["row"] for r in optional if r["why"]],
            "optional_note": optional_note,
            "manifests": {k: (file_sha256(p) if p.exists() else None) for k, p in manifests.items()}}


def _instant(text: str | None) -> datetime | None:
    """A saved cutoff as an instant (one without an offset is Singapore time)."""
    at = datetime.fromisoformat(text) if text else None
    return at.replace(tzinfo=STUDY_TZ) if at is not None and at.tzinfo is None else at


def record_for(paths, cve: str, at: datetime) -> str:
    """CVE's record for the cutoff AT, written once (or the saved one replayed), as the line printed for it."""
    out = paths.data / "data" / "stage6" / "switch" / f"{cve}-{at.strftime('%Y%m%dT%H%M%S')}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    if not out.exists():                              # the same instant saved under another name by an earlier writer
        out = next((p for p in sorted(out.parent.glob(f"{cve}-*.json"))
                    if _instant(json.loads(p.read_text()).get("at")) == at), out)
    replay = out.exists()                             # a decided cutoff: its first record stands, nothing else is read
    if not replay:
        record = decide(paths, cve, at)
        try:
            with out.open("x") as f:                  # written once
                f.write(json.dumps(record, indent=2) + "\n")
        except FileExistsError:                       # decided meanwhile by another run
            replay = True
    record = json.loads(out.read_text())
    note = ("; the decision recorded for this cutoff" + (f" at {record['observed']}" if record.get("observed") else "")
            + ", unchanged") if replay else ""
    missing = "; ".join(f"{r['row']}: {', '.join(r['why'])}" for r in record["missing"]) or "none"
    return (f"{cve}: {record['decision']}; required rows missing: {len(record['missing'])} of {len(REQUIRED)} "
            f"({missing}); optional rows failed: {len(record['optional_failed'])}; record {out}{note}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cve", action="append", required=True, help="a scheduled target; repeatable, one record each")
    ap.add_argument("--at", help="the cutoff the decision is for, ISO 8601, in Singapore time when it names no offset "
                    "(default: now)")
    args = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    at = datetime.fromisoformat(args.at) if args.at else datetime.now(STUDY_TZ)
    at = at.replace(tzinfo=STUDY_TZ) if at.tzinfo is None else at.astimezone(STUDY_TZ)   # one name per instant
    for cve in dict.fromkeys(args.cve):
        print(record_for(paths, cve, at))
    return 0


if __name__ == "__main__":
    sys.exit(main())
