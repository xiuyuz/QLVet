"""Component extraction and re-integration (handoff §11.2; the Stage 4 deliverable).

The seed run's harness and model move an accepted query's safe-path logic into
`ContainmentGuard.qll`, which defines `predicate isContainmentGuarded(DataFlow::Node node)`. They then
rewrite the query as `integrated.ql`, which uses it (prompts/r/extract.md). The extraction is
accepted only if:

- the integrated query imports the component and calls `isContainmentGuarded`;
- it makes the original's prediction on every case: reference pair, probes and developmental
  challenges, never a final family;
- removing the component changes some prediction. With `isContainmentGuarded` replaced by
  `none()`, a signature-compatible substitution (§11.5), the component must not be inert. A removal
  that does not compile is inconclusive, not evidence.

A failed extraction is an engineering failure, recorded, never evidence about the query (§11.2).

The same removal test (`removal`) rechecks integration in Stage 5's component unit: a revised
component is admitted only if its stub still changes a reference prediction (`integration_recheck`,
run_r's `admit_extra`; docs/STAGE5_DESIGN.md §3.3). It is also Stage 5's evidence without the
component (§3.4) and its use test (§8.2): one stub, one import rule and one counting rule for all.

    python -m lwt.components --seed-run RUN_ID --run-id ID
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from lwt.config import REPO_ROOT
from lwt.qlfiles import agent_files, freeze_query, pack_root
from lwt.refine_run import AdmitExtra, Ask, Case, Predict, Target, evaluate, seed_workspace

COMPONENT, PREDICATE = "ContainmentGuard", "isContainmentGuarded"
EXTRACT_PROMPT = REPO_ROOT / "prompts" / "r" / "extract.md"
_DECL = re.compile(rf"\bpredicate\s+{PREDICATE}\s*\(")
_IMPORT = re.compile(rf"^\s*(?:private\s+)?import\s+{COMPONENT}\b", re.M)


def without_component(library: str) -> str | None:
    """The library with the predicate stubbed to none(), its body kept under another name; None if absent."""
    if not _DECL.search(library):
        return None
    return _DECL.sub(f"predicate {PREDICATE}(DataFlow::Node node) {{ none() }}\n\npredicate {PREDICATE}Removed(",
                     library, count=1)


def imports(text: str) -> bool:
    """Whether QL TEXT imports the component (`private import` included)."""
    return _IMPORT.search(text) is not None


def defines(text: str) -> bool:
    """Whether QL TEXT defines the component's predicate."""
    return _DECL.search(text) is not None


def stub(query: Path, out: Path) -> Path | None:
    """QUERY's pack frozen under OUT with `isContainmentGuarded` stubbed to none() wherever it is defined, a
    signature-compatible substitution (§11.5); None if no file of the pack defines it."""
    return arm_pack(query, out, "none")


# The attribution replay (merged plan, 22 Nov 2026) splits a component into CodeQL's built-in path sanitizer and
# its own clauses. Pilot components wrote the built-in as `node instanceof PathInjectionSanitizer`.
_BUILTIN = re.compile(r"\b\w+\s+instanceof\s+PathInjectionSanitizer\b")
_BUILTIN_IMPORT = "import semmle.code.java.security.PathSanitizer"


def builtin_only(library: str) -> str | None:
    """The library with the predicate reduced to CodeQL's built-in `PathInjectionSanitizer`, its body kept under
    another name; None if absent."""
    if not _DECL.search(library):
        return None
    text = _DECL.sub(f"predicate {PREDICATE}(DataFlow::Node node) {{ node instanceof PathInjectionSanitizer }}\n\n"
                     f"predicate {PREDICATE}Removed(", library, count=1)
    return text if _BUILTIN_IMPORT in text else re.sub(r"^(import java\b.*)$", rf"\1\n{_BUILTIN_IMPORT}", text,
                                                       count=1, flags=re.M)


def learned_only(library: str) -> str | None:
    """The library with each `x instanceof PathInjectionSanitizer` replaced by none(): the component's own clauses
    without CodeQL's built-in sanitizer; None if absent."""
    return _BUILTIN.sub("none()", library) if _DECL.search(library) else None


ARMS = {"none": without_component, "builtin": builtin_only, "learned": learned_only, "both": None}


def arm_pack(query: Path, out: Path, arm: str) -> Path | None:
    """QUERY's pack frozen under OUT with the component's predicate rewritten for ARM (`ARMS`; "both" leaves it
    unchanged) wherever it is defined; None if no file of the pack defines it."""
    frozen = freeze_query(query, out)
    defining = [f for f in agent_files(out) if defines(f.read_text())]
    if ARMS[arm] is not None:
        for f in defining:
            f.write_text(ARMS[arm](f.read_text()))
    return frozen if defining else None


def removal(query: Path, out: Path, cases: Sequence[Case], predict: Predict, after: Mapping[str, bool | None]) -> dict:
    """The removal test on frozen QUERY, which predicted AFTER on CASES: its stub (`stub`), frozen under OUT, run on
    the same cases. "used" if a prediction moved, "inert" if none did, and "inconclusive" if the predicate is not
    defined or some case did not run with or without the component (`not_run` lists both sides): errors are never
    evidence (reviews S4-001, S5-007). Changes count only where both queries ran, and an inconclusive test keeps
    the ones it saw as partial evidence. With the stub's predictions and its pack."""
    stubbed = stub(query, out)
    if stubbed is None:
        return {"result": "inconclusive", "why": f"{PREDICATE} not defined", "pack": str(out)}
    without, _ = evaluate(predict, stubbed, cases)
    not_run = sorted(k for k, v in without.items() if v is None or after.get(k) is None)
    changes = sorted(k for k, v in without.items() if k not in not_run and v != after[k])
    return {"result": "inconclusive" if not_run else "used" if changes else "inert", "changes": changes,
            "not_run": not_run, "without": without, "pack": str(out)}


def removal_check(query: Path, out: Path, cases: Sequence[Case], predict: Predict,
                  after: Mapping[str, bool | None]) -> dict:
    """Stage 4's record of the removal test (`removal`): the result with the changed cases, or why it is
    inconclusive, with the changes it saw where both queries ran."""
    r = removal(query, out, cases, predict, after)
    if r["result"] != "inconclusive":
        return {"result": r["result"], "changes": r["changes"]}
    if r.get("not_run"):
        return {"result": "inconclusive", "why": "a query did not run on every case, with or without the component",
                "not_run": r["not_run"], "changes": r["changes"]}
    return {"result": "inconclusive", "why": r["why"]}


def integration_recheck(reference: Sequence[Case], predict: Predict) -> AdmitExtra:
    """run_r's admit_extra for the component unit: a revision is admitted only if its component is still
    load-bearing in the origin query, i.e. its stub changes a reference prediction (§11.4; STAGE5_DESIGN §3.3)."""
    def check(revised: Path, predictions: Mapping[str, bool | None]) -> list[str]:
        pack = pack_root(revised)
        removal = removal_check(revised, pack.with_name(f"{pack.name}-removed"), reference, predict, predictions)
        return [] if removal["result"] == "used" else [f"integration: removal check {removal['result']}"]
    return check


def extract(*, seed: Path, ws: Path, out: Path, repository: str, cve: str, cases: Sequence[Case], ask: Ask,
            predict: Predict, prompt: Path = EXTRACT_PROMPT) -> dict:
    """Extract, re-integrate and check one component. Errors are never agreement: a case that did not run,
    before or after, leaves behaviour unverified, and a removal that did not run on every case is
    inconclusive, not evidence (review S4-001). A RuntimeError from the window (isolation violation, rate
    limit, exhausted budget) ends the run, with the record so far. PROMPT is the window's prompt file
    (Stage 5's construction uses prompts/memory/extract.md)."""
    record: dict = {"accepted": False}
    try:
        _extract(record, seed=seed, ws=ws, out=out, repository=repository, cve=cve, cases=cases, ask=ask,
                 predict=predict, prompt=prompt)
    except RuntimeError as e:
        record.update(accepted=False, why=[f"stopped: {e}"])
    return record


def _extract(record: dict, *, seed: Path, ws: Path, out: Path, repository: str, cve: str, cases: Sequence[Case],
             ask: Ask, predict: Predict, prompt: Path) -> None:
    record["original"], record["original_with_sink"] = evaluate(predict, seed, cases)   # before any window
    seed_workspace(seed, ws, "original.ql")
    ask("extract_component", prompt.read_text().format(repository=repository, cve=cve))
    lib, integrated = ws / f"{COMPONENT}.qll", ws / "integrated.ql"
    if not (lib.exists() and integrated.exists()):
        record["why"] = ["no component written"]
        return
    text = integrated.read_text()
    uses = imports(text) and f"{PREDICATE}(" in text
    integrated_query = freeze_query(integrated, out / "integrated")
    record["component"] = str(out / "integrated" / f"{COMPONENT}.qll")
    record["integrated"], record["integrated_with_sink"] = evaluate(predict, integrated_query, cases)
    original, after = record["original"], record["integrated"]
    unverified = sorted(k for k in original if original[k] is None or after[k] is None)
    changed = sorted(k for k in original if k not in unverified and after[k] != original[k])
    removal = removal_check(integrated_query, out / "removed", cases, predict, after)
    why = [w for w, bad in (("the integrated query does not use the component", not uses),
                            (f"behaviour unverified on {unverified} (an evaluation did not run)", bool(unverified)),
                            (f"predictions changed on {changed}", bool(changed)),
                            (f"removal check {removal['result']}", removal["result"] != "used")) if bad]
    record.update(accepted=not why, why=why, uses=uses, unverified=unverified, changed=changed, removal=removal)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--seed-run", required=True)
    ap.add_argument("--run-id", required=True)
    args = ap.parse_args(argv)
    t = Target(args.seed_run, args.run_id, stage="stage4-extract", condition="R")
    record = extract(seed=t.seed, ws=t.ws, out=t.out, repository=t.fill["repository"], cve=t.cve,
                     cases=[*t.reference, *t.probes, *t.dev], ask=t.ask, predict=t.predict)
    summary = {"run_id": args.run_id, "seed_run": args.seed_run, "cve": t.cve, "harness": t.harness, "model": t.model,
               "provenance": t.provenance("components.extract: uses, every case ran and agrees, removal changes "
                                          "some case (S4-001)"),
               "invocations": t.invocations, **record, "evaluations": t.evaluations}
    (t.run_dir / "extract_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    print(json.dumps({k: summary.get(k) for k in ("run_id", "accepted", "why", "removal")}, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
