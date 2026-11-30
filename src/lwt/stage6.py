"""Stage 6's target-side steps (docs/STAGE6_PROTOCOL.md §2 Use; design review S6-003, S6-008).

    python -m lwt.stage6 factor --seed-run RUN_ID --run-id ID

`factor` moves a target's final QLCoder query's protection logic into the slot (one agent window, prompt
prompts/stage6/factor.md, which names no CWE). It runs under `refine_run.Target(public_only=True)`, which loads the
public reference pair from upstream's fix_info and nothing else, so no label builder's specification or variant
reaches it. The factoring is accepted only if (design review S6-008):
- the integrated query uses the slot;
- no QL library of the original pack changed (only the query and the new slot library differ); the whole-pack diff
  is saved for the operator, who reads it before any hidden scoring;
- on both reference versions it reproduces the original's alert sites (file, line and message of every result) and
  its method-level verdict (QLCoder's rule on the public target methods).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from lwt.components import COMPONENT, PREDICATE, imports
from lwt.config import REPO_ROOT
from lwt.qlfiles import freeze_query
from lwt.refine_run import Case, Target, seed_workspace

FACTOR_PROMPT = REPO_ROOT / "prompts" / "stage6" / "factor.md"


def sites(sarif: Path) -> list[tuple[str, int, str]]:
    """Every result's primary location and message, sorted: what a query reports and where."""
    out = []
    for run in json.loads(sarif.read_text())["runs"]:
        for r in run["results"]:
            loc = r["locations"][0]["physicalLocation"]
            out.append((loc["artifactLocation"]["uri"], loc.get("region", {}).get("startLine", 0),
                        r.get("message", {}).get("text", "")))
    return sorted(out)


def alert_sites(runner, query: Path, case: Case) -> dict | None:
    """QUERY's alert sites on CASE's database and its method-level verdict on CASE's target methods (QLCoder's rule);
    None if the evaluation did not run (never evidence)."""
    from lwt.codeql_runner import CodeQLError
    from lwt.protocol_a import classify, target_spans
    try:
        sarif = runner.analyze(case.db, query).sarif_path
    except CodeQLError:
        return None
    return {"sites": sites(sarif), "positive": classify(sarif, target_spans(case.source, list(case.target_methods)))["positive"]}


def pack_diff(original: Path, factored: Path) -> dict:
    """The whole-pack difference between two frozen packs: QL files added, removed or changed (by relative path), and a
    unified diff of each changed or added file, for the operator to read."""
    import difflib
    def files(root):
        return {p.relative_to(root).as_posix(): p.read_text() for p in root.rglob("*") if p.suffix in (".ql", ".qll")}
    a, b = files(original), files(factored)
    changed = sorted(k for k in a.keys() & b.keys() if a[k] != b[k])
    text = "".join("".join(difflib.unified_diff(a.get(k, "").splitlines(True), b.get(k, "").splitlines(True), k, k))
                   for k in sorted(set(changed) | (b.keys() - a.keys())))
    return {"added": sorted(b.keys() - a.keys()), "removed": sorted(a.keys() - b.keys()), "changed": changed,
            "diff": text}


def factor(*, seed: Path, ws: Path, out: Path, repository: str, cve: str, reference: list[Case], ask, site_of,
           prompt: Path = FACTOR_PROMPT) -> dict:
    """Factor SEED into the slot in workspace WS with one ASK window, checked on the REFERENCE pair with SITE_OF
    (query, case) -> alert sites or None. Returns the record; "factored" is the frozen integrated query."""
    record: dict = {"accepted": False}
    original = {c.case_id: site_of(seed, c) for c in reference}            # before the window
    seed_workspace(seed, ws, "original.ql")
    ask("factor_protection", prompt.read_text().format(repository=repository, cve=cve))
    lib, integrated = ws / f"{COMPONENT}.qll", ws / "integrated.ql"
    if not (lib.exists() and integrated.exists()):
        record["why"] = ["no slot written"]
        return record
    text = integrated.read_text()
    uses = imports(text) and f"{PREDICATE}(" in text
    factored = freeze_query(integrated, out / "factored")
    diff = pack_diff(seed.parent, factored.parent)
    (out / "factoring.diff").write_text(diff["diff"])
    libraries = [k for k in diff["changed"] + diff["removed"] if k.endswith(".qll")] + \
        [k for k in diff["added"] if k.endswith(".qll") and Path(k).name != f"{COMPONENT}.qll"]
    after = {c.case_id: site_of(factored, c) for c in reference}
    unverified = sorted(k for k in original if original[k] is None or after[k] is None)
    changed = sorted(k for k in original if k not in unverified and after[k]["sites"] != original[k]["sites"])
    verdicts = sorted(k for k in original if k not in unverified and after[k]["positive"] != original[k]["positive"])
    why = [w for w, bad in (("the integrated query does not use the slot", not uses),
                            (f"libraries outside the slot changed: {libraries}", bool(libraries)),
                            (f"alert sites unverified on {unverified} (an evaluation did not run)", bool(unverified)),
                            (f"alert sites changed on {changed}", bool(changed)),
                            (f"method-level verdict changed on {verdicts}", bool(verdicts))) if bad]
    record.update(accepted=not why, why=why, factored=str(factored), uses=uses, unverified=unverified,
                  changed=changed, verdicts_changed=verdicts, libraries_changed=libraries,
                  diff=str(out / "factoring.diff"), operator_checked=False,
                  original_sites=original, factored_sites=after)
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("factor")
    p.add_argument("--seed-run", required=True)
    p.add_argument("--run-id", required=True)
    a = ap.parse_args(argv)
    t = Target(a.seed_run, a.run_id, stage="stage6-factor", condition="S6", public_only=True,
               retrieval=False)                                   # the CodeQL language server only (S6-L01)
    record = factor(seed=t.seed, ws=t.ws, out=t.out, repository=t.fill["repository"], cve=t.cve,
                    reference=t.reference, ask=t.ask, site_of=lambda q, c: alert_sites(t.runner, q, c))
    summary = {"run_id": a.run_id, "seed_run": a.seed_run, "cve": t.cve, "harness": t.harness, "model": t.model,
               "code": t.code, "invocations": t.invocations, **record}
    (t.run_dir / "factor_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    print(json.dumps({k: summary.get(k) for k in ("run_id", "accepted", "why", "factored")}, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
