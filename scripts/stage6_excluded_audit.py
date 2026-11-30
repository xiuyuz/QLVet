"""The audit of the extension's excluded schedules (D-075; Stage 6 gate review S6-003).

    python scripts/stage6_excluded_audit.py [--launch-log FILE | --schedule NAME ...] [--bundle DIR] [--targets FILE]
                                            [--out DIR]

Every draw that a schedule launched for the extension scheduled, and that is not in the assembled export's scored
cohort, gets one terminal row: its schedule, target and draw, its terminal state, the reason the decisions record, the
settled tokens of the target runs it started, and the ids of its invocations whose usage is unresolved
(`lwt.stage6_target.draw_audit`, from the ledger, which it only reads; an unresolved usage is never counted as zero).
- **Launched schedules:** the launch log's target starts (`<time> <schedule> <CVE> target pgid=...`; by default
  $LWT_DATA_ROOT/data/stage6/extra-launch.log), or the schedules given with --schedule.
- **Scored cohort:** the bundle's draws.jsonl (by default $LWT_DATA_ROOT/data/stage6/export-extra). Its assembly.json
  names the exported schedules, the superseded ones and the cut draws.
- **Terminal states:**
  - "superseded": the schedule was assembled, but its target did not qualify at the cutoff, so none of its draws was
    exported;
  - "cut": an exported schedule's draw that assembly.json lists as cut;
  - "complete but excluded": the schedule was not assembled, and the draw's run ended with a complete manifest;
  - "stopped or interrupted": the schedule was not assembled, and the draw has no complete manifest.
- **Reasons:** a target's `status` and `reason` in configs/extra_targets/targets.yaml, D-075's record of each
  extension target. A superseded target's reason is its switch record's decision and the end of its label chain
  ($LWT_DATA_ROOT/data/stage6/labels/<CVE>.json), which D-081 records. A cut draw's reason is the cut's own.
- **Reconciliation:** every launched schedule must be exported, superseded or listed here, and every assembled
  schedule must have been launched. Each superseded draw's settled tokens and unresolved invocations must be the cost
  frozen in the bundle (assembly.json's audit), or the ledger is not the one the bundle was assembled with (an
  incomplete ledger settles nothing; review S6-003, round 3). On any problem the script prints it, exits 1 and writes
  nothing, so the previous generated audit stays.

It writes OUT/excluded_audit.json and OUT/excluded_audit.md (by default reports/stage6/extra). No model is called,
and nothing else is written.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

import yaml

from lwt.config import REPO_ROOT, LwtPaths
from lwt.provenance import code_state, file_sha256
from lwt.stage6_target import draw_audit, draws, root

LAUNCH = re.compile(r"^\S+ (\S+) (CVE-\d+-\d+) target pgid=")      # a launch log's line for a schedule's start
TARGETS = REPO_ROOT / "configs" / "extra_targets" / "targets.yaml"


def launched(log: Path) -> list[str]:
    """The schedules LOG started, in order, each once."""
    return list(dict.fromkeys(m.group(1) for line in log.read_text().splitlines() if (m := LAUNCH.match(line))))


def _json(path: Path) -> dict | None:
    return json.loads(path.read_text()) if path.is_file() else None


def superseded_reason(paths: LwtPaths, cve: str, switch: dict | None) -> str | None:
    """Why CVE's schedule exported nothing: its switch record's decision at the cutoff, and its label chain's end."""
    if switch is None:
        return None
    chain = _json(paths.data / "data" / "stage6" / "labels" / f"{cve}.json") or {}
    why = (chain.get("stop") or {}).get("why")
    return (f"its target did not qualify at the cutoff ({switch.get('at')}): its switch record says "
            f"\"{switch.get('decision')}\"" + (f"; its label chain ended {chain.get('status')}: {why}" if why else ""))


def audit(paths: LwtPaths, schedules: list[str], bundle: Path, targets: Path) -> dict:
    """The audit of SCHEDULES, the launched ones, against BUNDLE, the assembled export, with TARGETS' reasons."""
    assembly = json.loads((bundle / "assembly.json").read_text())
    exported = {e["schedule"] for e in assembly["exported"]}
    superseded = {s["schedule"] for s in assembly["audit"]["superseded"]}
    cut = {(c["schedule"], c["label"]): c for c in assembly.get("cut") or []}
    cohort = {(r["cve"], int(r["draw"])) for r in map(json.loads, filter(str.strip, (bundle / "draws.jsonl")
                                                                         .read_text().splitlines()))}
    switch = {s["cve"]: s for s in assembly.get("switch") or []}
    frozen = {d["label"]: d for s in assembly["audit"]["superseded"] for d in s.get("draws") or []}   # their costs
    config = {e["schedule"]: e for e in (yaml.safe_load(targets.read_text())["targets"] or {}).values()
              if e.get("schedule")}
    rows, inventory, problems = [], [], []
    for name in schedules:
        if _json(root(paths, name) / "schedule.json") is None:
            problems.append(f"{name}: launched, but it has no schedule ({root(paths, name) / 'schedule.json'})")
            continue
        where = "exported" if name in exported else "superseded" if name in superseded else "not assembled"
        scheduled = draws(paths, name)
        listed = []
        for d in scheduled:
            if name in exported and (d.cve, d.k) in cohort:
                continue                                                 # scored
            a = draw_audit(paths, d)
            if where == "exported":
                c = cut.get((name, d.label))
                state, decision, reason = "cut", "assembly.json (cut)", (c or {}).get("why")
                if c is None:
                    problems.append(f"{d.label} ({name}): exported, but neither in draws.jsonl nor cut")
            elif where == "superseded":
                state, decision, reason = "superseded", "D-081", superseded_reason(paths, d.cve, switch.get(d.cve))
                f = frozen.get(d.label)
                if f is None or (f.get("tokens"), f.get("unresolved") or []) != (a["tokens"], a["unresolved"]):
                    problems.append(f"{d.label} ({name}): the ledger settles {_n(a['tokens'])} tokens with "
                                    f"{len(a['unresolved'])} unresolved invocation(s), but assembly.json's audit froze "
                                    + (f"{_n(f.get('tokens'))} with {len(f.get('unresolved') or [])}" if f else "none")
                                    + ": the ledger is not the one the bundle was assembled with")
            else:
                entry = config.get(name) or {}
                state = ("complete but excluded" if (a["manifest"] or {}).get("run_status") == "complete" else
                         "stopped or interrupted")
                decision, reason = f"D-075 (targets.yaml: {entry.get('status')})", entry.get("reason")
            if not reason:
                problems.append(f"{d.label} ({name}): no recorded reason")
            rows.append({"schedule": name, "target": d.cve, "draw": d.k, "state": state, "manifest": a["manifest"],
                         "decision": decision, "reason": " ".join((reason or "").split()) or None,
                         "tokens": a["tokens"], "runs": sorted(a["runs"]), "unresolved": a["unresolved"]})
            listed.append(d.k)
        inventory.append({"schedule": name, "target": ", ".join(dict.fromkeys(d.cve for d in scheduled)),
                          "assembly": where, "draws": len(scheduled), "scored": len(scheduled) - len(listed),
                          "listed": len(listed)})
    problems += [f"{name}: assembled, but not among the launched schedules"
                 for name in sorted((exported | superseded) - set(schedules))]
    if unknown := [f"{r['target']} draw {r['draw']}" for r in rows if r["tokens"] is None]:
        problems.append(f"no ledger to settle the tokens of {unknown}")
    by_schedule: dict[str, int] = {}
    for r in rows:
        by_schedule[r["schedule"]] = by_schedule.get(r["schedule"], 0) + (r["tokens"] or 0)
    return {"inventory": inventory, "rows": rows,
            "totals": {"tokens": sum(by_schedule.values()), "by_schedule": by_schedule,
                       "unresolved": [i for r in rows for i in r["unresolved"]],
                       "superseded_here": sum(r["tokens"] or 0 for r in rows if r["state"] == "superseded"),
                       "superseded_in_assembly": assembly["audit"].get("superseded_target_run_tokens")},
            "problems": problems}


def _n(tokens: int | None) -> str:
    return "unknown" if tokens is None else f"{tokens:,}"


def markdown(rec: dict) -> str:
    """The audit REC, which reconciled, in Markdown."""
    totals = rec["totals"]
    reasons = {r["schedule"]: (r["decision"], r["reason"]) for r in rec["rows"]}
    return "\n".join([
        "# The extension's excluded schedules", "",
        f"Generated by `{rec['command']}` at {rec['at']} (Stage 6 gate review S6-003). Every draw that a schedule "
        "launched for the extension (D-075) scheduled and that is not in the scored cohort of the assembled export, "
        "with its terminal state, the reason the decisions record, the settled tokens of the target runs it started "
        "(`lwt.stage6_target.draw_audit`, from the ledger) and its invocations whose usage is unresolved, never "
        "counted as zero. The label chains' evaluator costs are not here: each chain's receipts hold them.", "",
        "## Launched schedules", "",
        "| Schedule | Target | In the assembly | Draws | Scored | Listed below |", "|---|---|---|---|---|---|",
        *(f"| {i['schedule']} | {i['target']} | {i['assembly']} | {i['draws']} | {i['scored']} | {i['listed']} |"
          for i in rec["inventory"]), "",
        "## Draws outside the scored cohort", "",
        "| Schedule | Target | Draw | Terminal state | Settled tokens | Unresolved invocations |",
        "|---|---|---|---|---|---|",
        *(f"| {r['schedule']} | {r['target']} | {r['draw']} | {r['state']} | {_n(r['tokens'])} | "
          f"{', '.join(r['unresolved']) or 'none'} |" for r in rec["rows"]),
        f"| **All** | | | | **{_n(totals['tokens'])}** | {len(totals['unresolved'])} |", "",
        "By schedule: " + "; ".join(f"{s} {_n(t)}" for s, t in totals["by_schedule"].items()) + ".", "",
        "## Reasons", "",
        *(f"- **{s}** ({d}): {r}" for s, (d, r) in reasons.items()), "",
        "## Reconciliation", "",
        "Every launched schedule is exported, superseded or listed above, and every assembled schedule was launched. "
        f"The superseded draws' settled tokens, {_n(totals['superseded_here'])}, and their unresolved invocations are "
        "the cost frozen in assembly.json's audit.", ""])


def main(argv: list[str] | None = None, paths: LwtPaths | None = None) -> int:
    paths = paths or LwtPaths.from_env()
    stage6 = paths.data / "data" / "stage6"
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    which = ap.add_mutually_exclusive_group()
    which.add_argument("--launch-log", type=Path, default=stage6 / "extra-launch.log",
                       help="the extension's launch log, whose target starts name the launched schedules")
    which.add_argument("--schedule", action="append", help="a launched schedule, instead of the launch log's "
                                                           "(repeatable)")
    ap.add_argument("--bundle", type=Path, default=stage6 / "export-extra", help="the assembled export")
    ap.add_argument("--targets", type=Path, default=TARGETS, help="the extension's targets and their reasons (D-075)")
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "reports" / "stage6" / "extra")
    a = ap.parse_args(sys.argv[1:] if argv is None else argv)
    schedules = a.schedule or launched(a.launch_log)
    rec = {"at": datetime.now().astimezone().isoformat(timespec="seconds"),
           "command": " ".join(["python scripts/stage6_excluded_audit.py", *(sys.argv[1:] if argv is None else argv)]),
           "inputs": {"launch": {"given": a.schedule} if a.schedule else {"log": str(a.launch_log),
                                                                          "sha256": file_sha256(a.launch_log)},
                      "launched": schedules,
                      "bundle": {"path": str(a.bundle), **{f: file_sha256(a.bundle / f)
                                                           for f in ("assembly.json", "draws.jsonl")}},
                      "targets": {"path": str(a.targets), "sha256": file_sha256(a.targets)},
                      "ledger": str(paths.ledger)},
           **audit(paths, schedules, a.bundle, a.targets), "code": code_state(REPO_ROOT)}
    if rec["problems"]:
        print("the audit does not reconcile, so nothing is written and the previous audit stays:\n"
              + "\n".join(f"- {p}" for p in rec["problems"]), file=sys.stderr)
        return 1
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "excluded_audit.json").write_text(json.dumps(rec, indent=2) + "\n")
    (a.out / "excluded_audit.md").write_text(markdown(rec))
    print(f"{len(rec['rows'])} draws outside the scored cohort, {_n(rec['totals']['tokens'])} settled tokens, "
          f"{len(rec['totals']['unresolved'])} unresolved invocations; written to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
