"""The operation candidates of the groundable construction sources (review S6-L02, round 3; for the operator's
decisions in configs/stage6_operation_decisions.yaml).

    python scripts/stage6_operation_candidates.py [--cve CVE ...] [--out reports/stage6/operation_candidates.md]

For each source: the methods the lift sees (the fix methods, upstream's fix_info in the public fixed version, and the
reached methods lwt.library.reached_methods shows), and in them every call that reads or writes a file through the
JDK (lwt.library.FILE_OPERATION_QL). Each call's operand is its argument, or its receiver for a call without one; for
each: file:line, callee, operand expression, enclosing method, whether CodeQL finds taint flow to it from the
checked value (the variable the hand-written lift tests/contrast_lifts/<CVE>.java checks, in a fix method), whether
the operation check can match it (lwt.library.VERIFY_QL matches a reference-typed argument only: never a
zero-argument call's receiver or a primitive argument; review S6-L12, round 4), and three lines of context.
Development data only; the decisions are the operator's.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

from lwt import contrast
from lwt import library as L
from lwt.config import REPO_ROOT, LwtPaths
from lwt.refine_run import public_reference_cases

SOURCES = ("CVE-2018-1002200", "CVE-2018-1002202", "CVE-2018-1002201", "CVE-2022-4244")
LIFTS = REPO_ROOT / "tests" / "contrast_lifts"

CANDIDATES_QL = """\
/**
 * @name File operations in the methods the lift sees, with flow from the checked value
 * @kind problem
 * @problem.severity recommendation
 * @id lwt/stage6/operation-candidates
 */

import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dataflow.TaintTracking

predicate lwtFixMethod(Callable m) {{
{fix}
}}

predicate lwtShown(Callable m) {{
  lwtFixMethod(m)
  or
{shown}
}}

{file_operation}

/** The operand of a file call: its arguments, or its receiver if it takes none. */
predicate lwtOperand(Call call, Expr operand) {{
  lwtFileOperation(call) and
  (operand = call.getAnArgument() or not exists(call.getAnArgument()) and operand = call.getQualifier())
}}

module LwtCheckedConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node n) {{
    exists(LocalScopeVariable v |
      lwtFixMethod(v.getCallable()) and v.getName() = "{checked}" and n.asExpr() = v.getAnAccess()
    )
  }}

  predicate isSink(DataFlow::Node n) {{ lwtOperand(_, n.asExpr()) }}
}}

module LwtCheckedFlow = TaintTracking::Global<LwtCheckedConfig>;

string lwtType(Call c) {{
  result = c.(ClassInstanceExpr).getConstructedType().getSourceDeclaration().getName()
  or
  result = c.(MethodCall).getMethod().getDeclaringType().getSourceDeclaration().getName()
}}

string lwtMember(Call c) {{
  c instanceof ClassInstanceExpr and result = "<init>"
  or
  result = c.(MethodCall).getMethod().getName()
}}

from Call call, Expr operand, string flow, string role, string kind
where
  lwtOperand(call, operand) and
  lwtShown(call.getEnclosingCallable()) and
  (if LwtCheckedFlow::flowToExpr(operand) then flow = "flow" else flow = "no flow") and
  (if operand = call.getAnArgument() then role = "argument" else role = "receiver") and
  (if operand.getType() instanceof RefType then kind = "reference" else kind = "primitive")
select operand, lwtType(call) + "." + lwtMember(call) + "|" + call.getEnclosingCallable().getDeclaringType().getName() +
  "." + call.getEnclosingCallable().getName() + "|" + flow + "|" + operand.getType().getErasure().getName() + "|" +
  call.getLocation().getStartLine().toString() + "|" + role + "|" + kind
"""


def methods_predicate(targets: list[tuple], var: str = "m") -> str:
    """QL disjuncts naming each (file, class, method[, (first, last) line]): with lines, the one overload there."""
    return "\n  or\n".join(f'  {var}.getFile().getAbsolutePath().matches("%/{t[0]}") and {var}.getName() = "{t[2]}"'
                           + (f' and {var}.getDeclaringType().getName() = "{t[1]}"' if t[1] else "")
                           + (f" and {var}.getLocation().getStartLine() in [{t[3][0]} .. {t[3][1]}]" if len(t) > 3 else "")
                           for t in targets) or "  none()"


def candidates(paths: LwtPaths, runner, cve: str, out: Path) -> dict:
    fixed = public_reference_cases(paths, cve)[1]
    checked = contrast.parse((LIFTS / f"{cve}.java").read_text()).checked
    fix = [(t.split("::")[0], *t.split("::")[1].rpartition(".")[::2]) for t in fixed.target_methods]
    shown = L.reached_methods(runner, fixed, out / "reached")
    query = CANDIDATES_QL.format(fix=methods_predicate(fix), checked=checked, file_operation=L.FILE_OPERATION_QL,
                                 shown=methods_predicate([(m["file"], m["class"], m["method"], m["lines"])
                                                          for m in shown]))
    pack = out / "candidates"
    pack.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", pack / "qlpack.yml")
    (pack / "candidates.ql").write_text(query)
    sarif = runner.analyze(fixed.db, pack / "candidates.ql").sarif_path
    found = []
    for run in json.loads(sarif.read_text())["runs"]:
        for r in run["results"]:
            loc = r["locations"][0]["physicalLocation"]
            file, region = loc["artifactLocation"]["uri"], loc["region"]
            text = (Path(fixed.source) / file).read_text().splitlines()[region["startLine"] - 1]
            operand = (text[region.get("startColumn", 1) - 1:region["endColumn"] - 1]
                       if region.get("endLine", region["startLine"]) == region["startLine"] and region.get("endColumn")
                       else text[region.get("startColumn", 1) - 1:].strip() + " ...")
            callee, method, flow, operand_type, call_line, role, kind = r["message"]["text"].split("|")
            found.append({"file": file, "line": int(call_line), "callee": callee, "method": method,
                          "flow": flow == "flow", "operand_type": operand_type, "operand": operand,
                          "ineligible": ineligible(role, kind)})
    return {"cve": cve, "checked": checked, "fixed": fixed, "fix_methods": list(fixed.target_methods),
            "shown": [m["where"] for m in shown], "rows": found}


def ineligible(role: str, kind: str) -> str | None:
    """Why the operation check cannot match a candidate whose operand has ROLE ("argument" or "receiver") and KIND
    ("reference" or "primitive"): VERIFY_QL matches a reference-typed argument only (review S6-L12). None: it can."""
    return ("a zero-argument call's receiver" if role == "receiver" else
            "a primitive argument" if kind == "primitive" else None)


def render(results: list[dict]) -> str:
    out = ["# Operation candidates of the groundable construction sources", "",
           f"Generated by `python scripts/stage6_operation_candidates.py` on {datetime.now():%Y-%m-%d %H:%M} for the "
           "operator's decisions in `configs/stage6_operation_decisions.yaml` (review S6-L02, round 3). For each "
           "source: the methods the lift sees (the fix methods, upstream's fix_info, in the public fixed version, and "
           "the reached methods that `lwt.library.reached_methods` shows), and in them every call that reads or writes "
           "a file through the JDK. A call's operand is its argument, or its receiver if it takes none. **Flow** is "
           "CodeQL taint flow (global, `TaintTracking::Global`) to the operand from the checked value: the variable "
           "that the source's hand-written lift (`tests/contrast_lifts/<CVE>.java`) checks, read in a fix method. A "
           "witness with flow is accepted automatically; any other site needs a decision (accept or reject, with a "
           "reason) keyed by source CVE and site (file, line, callee, operand type). **Eligible** says whether the "
           "operation check (`lwt.library.VERIFY_QL`) can match the site at all (review S6-L12, round 4): it matches "
           "a call's reference-typed argument only, so a site whose operand is a zero-argument call's receiver or a "
           "primitive argument is never a witness, and a decision on it has no effect.", ""]
    for r in results:
        src = Path(r["fixed"].source)
        out += [f"## {r['cve']}", "", f"Checked value: `{r['checked']}`. Fix methods: "
                + ", ".join(f"`{m}`" for m in r["fix_methods"]) + ". Reached methods shown to the lift: "
                + (", ".join(f"`{m}`" for m in r["shown"]) or "none") + ".", "",
                "| Site (file:line) | Callee | Operand type | Operand | Enclosing method | Flow from the checked value "
                "| Eligible |",
                "|---|---|---|---|---|---|---|"]
        for row in sorted(r["rows"], key=lambda x: (x["file"], x["line"], x["callee"])):
            out.append(f"| `{row['file']}:{row['line']}` | `{row['callee']}` | `{row['operand_type']}` | "
                       f"`{row['operand'].replace('|', '¦')}` | `{row['method']}` | {'yes' if row['flow'] else 'no'} | "
                       + (f"no: {row['ineligible']}" if row["ineligible"] else "yes") + " |")
        out += ["", "Context (three lines around each call):", ""]
        for row in sorted(r["rows"], key=lambda x: (x["file"], x["line"], x["callee"])):
            lines = (src / row["file"]).read_text().splitlines()
            lo, hi = max(1, row["line"] - 1), min(len(lines), row["line"] + 1)
            out += [f"`{Path(row['file']).name}:{row['line']}` `{row['callee']}`:", "", "```java",
                    *(f"{n:5d}  {lines[n - 1]}" for n in range(lo, hi + 1)), "```", ""]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cve", action="append")
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "reports" / "stage6" / "operation_candidates.md")
    args = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    runner = contrast._runner(paths)
    work = paths.runs / "_stage6_candidates" / f"{datetime.now():%Y%m%d-%H%M%S}"
    results = [candidates(paths, runner, cve, work / cve) for cve in (args.cve or SOURCES)]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(results))
    print(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
