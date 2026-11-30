"""The operator's label disposition (docs/STAGE6_PROTOCOL.md §6; pre-launch review S6-PL-003).

    python scripts/label_disposition.py --cve CVE [--twins] [--resolutions FILE] [--show-disagreements]
                                        [--dry-run DIR] [--checkers gpt-6.2-astra,opus-5-5]

For one label set, CVE's challenges or with --twins its one-edit twins, it reads
- the construction labels: private_evaluation/<set>.labels.candidates.csv as the generator writes them, or, for a set
  prepared before candidate files existed, the label content of private_evaluation/<set>.labels.csv, which a run
  that writes saves first as that set's candidates file, so a later run reads the same construction labels;
- both blind checkers' latest runs, their verdicts bound to program digests as scripts/label_agreement.py binds them
  (recorded in the receipt, or backfilled from the checker's copy or the generation record);
- the current programs (lwt.label_check.programs over the set's public manifest);
- the operator's resolutions (--resolutions, a CSV with challenge_id, decision, reason; the decision is
  accept-construction, accept-other-label or keep-pending),
and writes the reviewed label file, private_evaluation/<set>.labels.csv (with --dry-run, DIR/<set>.labels.csv, and
nothing under private_evaluation/ changes). Each row keeps the construction label and gets:
- label_status "accepted" when both checkers' verdicts on the current program agree with the construction label on
  both witnesses and both labels (basis "agreed"), or when the operator resolved its disagreement by accepting the
  construction label or the label both checkers give (basis "operator-resolved: <decision>: <reason>"); otherwise
  "pending", with why: a verdict missing or not on the current program (a fresh check is needed), an unresolved
  disagreement, the operator's keep-pending, or a construction label made for another program. A pending row is never
  scored.
- program, the current program's digest, and receipts, each checker's run with the basis of its digests.
A resolution decides only a disagreement between two verdicts on the current program; any other is recorded in its
row as not applied, with why. Nothing is carried over from an earlier file, so a rerun on unchanged inputs writes the
same file, and a changed program, whose verdicts are then stale, resets its row to pending. A preparation rerun
rewrites the reviewed file (lwt.challenges.keep_reviewed keeps a decision only for an unchanged program and label);
run the disposition again after it.

A set without a public manifest or construction labels is reported as "subject unavailable", with nothing written
and exit code 0, so a run over several sets goes on (review S6-PL-009). It prints the counts, and every pending row and
resolution. For a held-out CVE (configs/split.yaml: course_holdout or
paper_holdout, or a CVE it does not list) rows are named by challenge id and family only, with no label or program
content, unless --show-disagreements is given, which the operator uses only after the pre-scoring record.
--show-disagreements is a read-only preview (review S6-004): it prints the listing with labels and digests and writes
nothing (with --dry-run DIR, only DIR's file), so it never undoes the resolutions the final disposition applied.
"""

from __future__ import annotations

import argparse
import csv
import io
import sys
from collections import Counter
from pathlib import Path

import label_agreement as agreement
from lwt.challenges import PRIVATE_FIELDS, publish
from lwt.config import LwtPaths
from lwt.label_check import programs
from lwt.memory import HOLDOUT_ROLES

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / "private_evaluation"
DECISIONS = ("accept-construction", "accept-other-label", "keep-pending")
FIELDS = (*PRIVATE_FIELDS, "basis", "receipts")


def construction(root: Path, name: str) -> tuple[list[dict], bool]:
    """The construction labels, and whether they come from a candidates file."""
    path = root / f"{name}.labels.candidates.csv"
    with (path if path.exists() else root / f"{name}.labels.csv").open(newline="") as f:
        return list(csv.DictReader(f)), path.exists()


def _csv(rows: list[dict], fields: tuple[str, ...]) -> str:
    text = io.StringIO()
    w = csv.DictWriter(text, fieldnames=fields, extrasaction="ignore", lineterminator="\r\n")
    w.writeheader()
    w.writerows(rows)
    return text.getvalue()


def keys(row: dict) -> dict[str, str]:
    """A label's two witnesses and two labels, as scripts/label_agreement.py compares them."""
    escapes = row["escapes"].split(";")
    return {**{w: "escapes" if w in escapes else "contained" for w in agreement.WITNESSES},
            "label_cve": row["label_cve"], "label_strict": row["label_strict"]}


def resolutions(path: Path | None, ids: set[str]) -> dict[str, dict]:
    if path is None:
        return {}
    with path.open(newline="") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        if r["challenge_id"] not in ids:
            raise SystemExit(f"{path}: {r['challenge_id']} is not in this label set")
        if r["decision"] not in DECISIONS or not r.get("reason", "").strip():
            raise SystemExit(f"{path}: {r['challenge_id']}: a decision of {DECISIONS} and a reason are required")
    if repeated := [c for c, n in Counter(r["challenge_id"] for r in rows).items() if n > 1]:
        raise SystemExit(f"{path}: more than one resolution for {', '.join(repeated)}")
    return {r["challenge_id"]: r for r in rows}


def checker_verdicts(name: str, checkers: list[str], root: Path, ids: list[str], current: dict) -> dict[str, tuple]:
    """Per checker: its latest run as "<checker>/<run> (<digest basis>)", its verdicts on the current programs, and
    why it has none for any other challenge."""
    out = {}
    for n in checkers:
        runs = agreement.runs_of(n, name, root)
        rows, why = agreement.checker(runs[-1] if runs else None)
        if rows is None:
            out[n] = (f"{n}: none ({why})", {}, {"*": why})
            continue
        verdicts, _ = agreement.index(rows, ids, n)
        seen, basis, reasons = agreement.shown(runs[-1])
        old = agreement.stale(verdicts, seen, current, reasons)
        out[n] = (f"{n}/{runs[-1].name} ({basis})", {c: v for c, v in verdicts.items() if c not in old},
                  {c: f"stale ({w}); a fresh check is required" for c, w in old.items()})
    return out


def dispose(rows: list[dict], verdicts: dict[str, tuple], current: dict, ambiguous: set[str],
            decided: dict[str, dict]) -> list[dict]:
    """The reviewed rows (FIELDS), with an extra "detail" key for the listing."""
    out = []
    for row in rows:
        cid, label = row["challenge_id"], keys(row)
        r = {k: row.get(k, "") for k in PRIVATE_FIELDS} | {"program": current.get(cid) or "",
                                                           "receipts": "; ".join(v[0] for v in verdicts.values())}
        got = {n: v[1].get(cid) for n, v in verdicts.items()}
        why = ["listed more than once in the manifest"] if cid in ambiguous else []
        if not current.get(cid):
            why.append("no current program (not generated, or its tree is gone)")
        elif row.get("program") and row["program"] != current[cid]:
            why.append("the construction label was made for another program")
        why += [f"{n}: {v[2].get(cid) or v[2].get('*') or 'no verdict in its latest run'}"
                for n, v in verdicts.items() if got[n] is None]
        res, applied = decided.get(cid), False
        if why:
            r["label_status"], r["basis"] = "pending", "pending: " + "; ".join(why)
        elif not (differ := [n for n, g in got.items() if any(g[k] != label[k] or g[k] == "uncertain"
                                                              for k in label)]):
            r["label_status"], r["basis"] = "accepted", "agreed"
        elif res is None:
            r["label_status"], r["basis"] = "pending", f"pending: unresolved disagreement ({', '.join(differ)})"
        elif res["decision"] in ("accept-construction", "keep-pending"):
            r["label_status"] = "accepted" if res["decision"] == "accept-construction" else "pending"
            r["basis"], applied = f"operator-resolved: {res['decision']}: {res['reason']}", True
        elif all(g[k] == next(iter(got.values()))[k] != "uncertain" for g in got.values() for k in label):
            other = next(iter(got.values()))                  # the label both checkers give
            r |= {"escapes": ";".join(w for w in agreement.WITNESSES if other[w] == "escapes"),
                  "label_cve": other["label_cve"], "label_strict": other["label_strict"]}
            r["label_status"], r["basis"] = "accepted", f"operator-resolved: accept-other-label: {res['reason']}"
            applied = True
        else:
            r["label_status"], r["basis"] = "pending", (f"pending: unresolved disagreement ({', '.join(differ)}); "
                                                        "accept-other-label needs both checkers to give one label")
        if res is not None and not applied:
            r["basis"] += (f"; resolution not applied ({res['decision']}: {res['reason']}): it decides only a "
                           "disagreement between two verdicts on the current program")
        r["detail"] = "; ".join([f"construction {_short(label)}",
                                 *(f"{n} {_short(g)}" if g else f"{n} none" for n, g in got.items())])
        out.append(r)
    return out


def _short(k: dict) -> str:
    return " ".join(agreement.SHORT[k[x]] for x in ("parent", "sibling", "label_cve", "label_strict"))


def main(argv: list[str] | None = None, root: Path = ROOT, challenges: Path | None = None,
         roles: dict[str, str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cve", required=True)
    ap.add_argument("--twins", action="store_true", help="the CVE's one-edit twins (<CVE>.twins)")
    ap.add_argument("--resolutions", type=Path, help="CSV: challenge_id, decision, reason")
    ap.add_argument("--show-disagreements", action="store_true",
                    help="a read-only preview: print labels and digests for a held-out CVE too, and write nothing "
                         "(only after the pre-scoring record)")
    ap.add_argument("--dry-run", type=Path, metavar="DIR", help="write the reviewed file to DIR instead")
    ap.add_argument("--checkers", default="gpt-6.2-astra,opus-5-5")
    args = ap.parse_args(argv)
    name = f"{args.cve}.twins" if args.twins else args.cve
    challenges = challenges or LwtPaths.from_env().data / "data" / "challenges"
    if roles is None:
        from lwt.memory_run import load_split
        roles = {cve: s["role"] for cve, s in load_split().items()}
    held_out = roles.get(args.cve) in HOLDOUT_ROLES or args.cve not in roles
    manifest = challenges / f"{name}.public.jsonl"
    labels = [root / f"{name}.labels.candidates.csv", root / f"{name}.labels.csv"]
    if not manifest.is_file() or not any(p.is_file() for p in labels):     # review S6-PL-009: not an error
        print(f"{name}: subject unavailable (" + ("no public manifest" if not manifest.is_file() else
                                                   "no construction labels") + "); nothing written")
        return 0
    ids, ambiguous, _ = agreement.manifest_ids(name, challenges)
    current = programs(challenges / f"{name}.public.jsonl")
    rows, from_candidates = construction(root, name)
    decided = resolutions(args.resolutions, {r["challenge_id"] for r in rows})
    reviewed = dispose(rows, checker_verdicts(name, args.checkers.split(","), root, ids, current), current, ambiguous,
                       decided)
    preview = args.show_disagreements and not args.dry_run      # the operator's view writes nothing (review S6-004)
    out = None if preview else (args.dry_run or root) / f"{name}.labels.csv"
    if not from_candidates and not args.dry_run and not preview:    # keep the construction labels this file held
        publish(root / f"{name}.labels.candidates.csv", _csv([{**r, "label_status": "pending"} for r in rows],
                                                              PRIVATE_FIELDS))
    if out:
        publish(out, _csv(reviewed, FIELDS))
    kinds = Counter((r["label_status"], r["basis"].split(":")[0]) for r in reviewed)
    print(f"{name}: {len(reviewed)} rows: {kinds[('accepted', 'agreed')]} accepted (agreed), "
          f"{kinds[('accepted', 'operator-resolved')]} accepted (operator-resolved), "
          f"{sum(n for (s, _), n in kinds.items() if s == 'pending')} pending; "
          + (f"written to {out}" if out else "a preview: nothing written"))
    show = not held_out or args.show_disagreements
    for r in reviewed:
        if r["basis"] != "agreed":
            state = r["basis"] if r["label_status"] == "pending" else f"{r['label_status']} ({r['basis']})"
            print(f"- {r['challenge_id']} ({r['family']}): {state}"
                  + (f" [{r['detail']}; program {r['program'] or 'none'}]" if show else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
