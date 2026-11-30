"""Matched compute (docs/STAGE6_PROTOCOL.md §4): a finished adapted-QLCoder run continued for more Phase 3 windows,
with pair-test feedback only.

    python -m lwt.qlcoder_continue --run RUN --run-id ID [--windows 2] [--stage stage6-control]

The new run ID starts where RUN's next window would have started (review S6R-003):
- RUN's corpus copy (its Phase 1 collection, Phase 2's AST cache, only its own NVD record);
- every file of RUN's workspace that the agent could see (hidden entries, which only the harness and the CLIs
  write, are left out and listed);
- the feedback RUN's next window would have received: upstream's saved feedback on RUN's last iteration
  (feedback_iter_<n>.txt), or, when that iteration was accepted and upstream saved none, the feedback upstream gives
  when it evaluates that iteration's frozen pack again (`qlcoder_adapter.snapshot`).
Then WINDOWS refinement windows run as RUN's iterations n+1, n+2, ... would have: upstream's refinement prompt and
evaluation, our backend and harness (lwt.qlcoder_adapter, unchanged). The continuation has its own explicit allowance:
WINDOWS windows, each with the per-window limits (turns, timeout); RUN's consumed wall clock and tokens are not
carried over, the configured run-level caps stay as safety stops, and each window's wall time and tokens and the
totals are recorded. The kept query is the last one that passes the pair test, or RUN's accepted query if no
window's does (a frozen rule), as the pack frozen when it was evaluated. runs/<ID>/run_summary.json has the adapter's
shape, so its outcome reads as any run's (`lwt.stage6_target.query_record`), with `continued_from`, `resumed`,
`allowance`, `windows` and `kept_from`.

Upstream's orchestrator has no entry point for this, so the loop below calls its own steps in its own order
(`_test_iteration_query`, `_generate_feedback`, `_create_refinement_prompt`, `_execute_single_context_window`), the
steps of `QLAgentIterative._run_iterative_phase3`, except that it does not stop at the first accepted window.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
import time
from collections.abc import Mapping
from pathlib import Path

from lwt.budget import Caps, Ledger
from lwt.config import LwtPaths
from lwt.mcp import chroma_client
from lwt.process import stop_on_signals
from lwt.provenance import file_sha256, tree_digest
from lwt.qlcoder_adapter import (RunContext, RunStopped, build_agent, configure_upstream, evaluated, prepare_run,
                                 provenance)
from lwt.qlfiles import agent_files, mirror, pack_root


def last_feedback(summary: Mapping) -> dict:
    """The feedback RUN's next window would have received: upstream's saved feedback on RUN's last iteration; or, when
    that iteration was accepted (upstream saves none then), what is needed to generate it again: the iteration's frozen
    pack and the name its query had."""
    its = summary.get("iterations") or []
    if not its:
        raise SystemExit(f"{summary['run_id']} ran no iteration: nothing to continue")
    last = its[-1]
    if summary.get("accepted") and summary.get("accepted_iteration") == last["iteration"]:
        if not summary.get("final_frozen"):
            raise SystemExit(f"{summary['run_id']}: its accepted iteration has no frozen pack (before S6R-001)")
        return {"iteration": last["iteration"], "source": "regenerated", "frozen": summary["final_frozen"],
                "query_name": Path(last["query_path"]).name}
    saved = Path(summary["analysis_dir"]) / "results" / f"feedback_iter_{last['iteration']}.txt"
    if not saved.is_file():
        raise SystemExit(f"{summary['run_id']}: upstream saved no feedback on its last iteration ({saved})")
    return {"iteration": last["iteration"], "source": "saved", "path": str(saved), "sha256": file_sha256(saved),
            "text": saved.read_text()}


def kept(summary: Mapping, iterations: list[dict]) -> tuple[dict | None, str | None]:
    """§4's frozen rule: the last query that passes the pair test, a window's, or else RUN's accepted query, as the
    pack frozen when it was evaluated (`qlcoder_adapter.snapshot`, review S6R-001); and where it came from."""
    passing = [it for it in iterations if it["success"]]
    if passing:
        return passing[-1]["frozen"], f"iteration {passing[-1]['iteration']}"
    if summary.get("accepted"):
        return summary.get("final_frozen"), "the continued run's accepted query"
    return None, None


def base_diagnostic(summary: Mapping) -> dict | None:
    """RUN's last compiled snapshot when RUN accepted nothing: the continuation's labelled rejected diagnostic if none
    of its own windows compiles (review S6R-004, round 2); None for an accepted RUN, whose query `kept` keeps."""
    if summary.get("accepted"):
        return None
    return next((it["frozen"] for it in reversed(summary.get("iterations") or []) if it.get("frozen")), None)


def resume(ctx: RunContext, orig: Path) -> dict:
    """RUN's state as its next window would have found it: its corpus copy in place of the fresh one, and every file
    of its workspace the agent could see; hidden entries (written by the harness and the CLIs) are left out. Returns
    what was restored and what was left out."""
    shutil.rmtree(ctx.run_dir / "corpus")
    shutil.copytree(orig / "corpus", ctx.run_dir / "corpus")
    skipped = []
    for p in sorted((orig / "work").iterdir()):
        if p.name.startswith("."):
            skipped.append(p.name)
        elif p.is_dir():
            shutil.copytree(p, ctx.workspace / p.name, dirs_exist_ok=True)
        else:
            shutil.copy2(p, ctx.workspace / p.name)
    files = sorted(f.relative_to(ctx.workspace).as_posix() for f in ctx.workspace.rglob("*") if f.is_file())
    return {"workspace": files, "skipped": skipped}


def collection(corpus: Path) -> str:
    """RUN's Phase 1 collection in its corpus copy (upstream names it cve_analysis_<cve>_<pid>_<time>). Read from RUN's
    own copy before this process opens the new run's: chromadb keeps one client per path in a process, and
    `prepare_run` has opened the new path on the fresh copy that `resume` then replaces."""
    (name,) = [n for n in (getattr(c, "name", c) for c in chroma_client(corpus).list_collections())
               if n.startswith("cve_analysis_")]
    return name


def restore_frozen(frozen: Mapping, out: Path, name: str) -> Path:
    """The frozen pack's query written to OUT as NAME in its own directory relative to the pack (so a sibling import
    resolves as it did; review S6R-003, round 2), with its libraries at their places: the bytes of the iteration it
    froze, for upstream to evaluate again."""
    src = pack_root(Path(frozen["query"]))
    if tree_digest(src) != frozen["pack_digest"]:
        raise SystemExit(f"{src} is not the pack frozen as it was evaluated")
    for lib in (f for f in agent_files(src) if f.suffix == ".qll"):
        (out / lib.relative_to(src)).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(lib, out / lib.relative_to(src))
    query = out / Path(frozen["query"]).parent.relative_to(src) / name
    query.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(frozen["query"], query)
    return query


async def windows(agent, task, out: Path, start: Mapping, first: int, n: int, name: str):
    """Upstream's loop from RUN's last iteration: START's feedback (saved, or generated again by evaluating its frozen
    pack), then N refinement windows numbered from FIRST, each evaluated and fed back as upstream does. Returns the
    re-evaluation, if one ran."""
    retest = None
    if start["source"] == "saved":
        feedback = start["text"]
    else:
        previous = restore_frozen(start["frozen"], out, start["query_name"])
        retest = await agent._test_iteration_query({"success": True, "output": f"QUERY_FILE_PATH: {previous}"}, task,
                                                   str(out), start["iteration"])
        feedback = agent._generate_feedback(retest, task)
    for i in range(first, first + n):
        prompt = agent._create_refinement_prompt(task, feedback, i, name)
        result = await agent._execute_single_context_window(None, prompt, str(out), task, 3, f"phase3_iter_{i}")
        it = await agent._test_iteration_query(result, task, str(out), i)
        agent.iteration_results.append(it)
        feedback = agent._generate_feedback(it, task)
        (out / f"feedback_iter_{i}.txt").write_text(feedback or "No feedback generated")
    return retest


def allowance(limits: Mapping, n: int) -> dict:
    """The continuation's explicit allowance (review S6R-003): N windows, each with the per-window limits."""
    return {"windows": n, "per_window": {"max_turns": limits["max_turns_per_context_window"],
                                         "timeout_s": limits["context_window_timeout_s"]},
            "carried_over": "nothing: the continued run's wall clock and tokens are its own; the configured "
                            "run-level caps stay as safety stops"}


def window_usage(ctx: RunContext, ledger: Ledger) -> list[dict]:
    """Each window's wall time and tokens (the ledger's settled usage; an unresolved window is listed as such)."""
    out = []
    for inv in ctx.invocations:
        row = ledger.row(inv["invocation_id"])
        tokens = {k: row[f"{k}_tokens"] for k in ("input", "cache_read", "cache_write", "output", "reasoning")}
        out.append({"phase": inv["phase"], "invocation_id": inv["invocation_id"], "wall_s": inv["duration_s"],
                    "error_kind": inv["error_kind"], "status": row["status"],
                    "tokens": {**tokens, "total": sum(tokens[k] or 0 for k in ("input", "cache_read", "cache_write",
                                                                                "output"))}
                    if row["status"] == "settled" else None})
    return out


def continue_run(ctx: RunContext, orig: Mapping, *, start: Mapping, name: str, resumed: Mapping, diff_text: str,
                 n: int, ledger: Ledger, caps: Caps) -> dict:
    """ORIG's run continued in CTX for N windows from START's feedback (the module's docstring), its Phase 1
    collection NAME; writes and returns its run summary."""
    configure_upstream(ctx)
    if ctx.limits.get("run_wall_clock_s"):
        ctx.deadline = time.monotonic() + float(ctx.limits["run_wall_clock_s"])
    from config import AST_CACHE, NVD_CACHE
    from data_types import VulnAnalysisTask

    ran = len(orig["iterations"])
    agent = build_agent(ctx, ledger, caps, ran + n)
    out = ctx.run_dir / "qlcoder" / "output" / f"ql_agent_{ctx.cve}_continued" / "results"
    out.mkdir(parents=True)
    shutil.copy2(ctx.run_dir / "qlcoder" / "qlpack.yml", out / "qlpack.yml")
    agent.setup_chroma_db()
    agent.temp_dir, agent.output_dir = str(out.parent), str(out)
    agent.setup_logging(str(out))
    task = VulnAnalysisTask(vuln_db_path=str(ctx.run_dir / "dbs" / f"{ctx.cve}-vul"),
                            fixed_db_path=str(ctx.run_dir / "dbs" / f"{ctx.cve}-fix"), fix_commit_diff=diff_text,
                            cve_id=ctx.cve, output_dir="output", working_dir=str(out), max_iteration=ran + n,
                            model=ctx.model, ast_cache=AST_CACHE, nvd_cache=NVD_CACHE)
    ctx.handed = mirror(ctx.workspace, out, set())
    retest, began = None, time.monotonic()
    try:
        retest = asyncio.run(windows(agent, task, out, start, ran + 1, n, name))
    except RunStopped:                       # a rate limit, an exhausted budget or an isolation violation (D-033)
        pass
    wall_s = round(time.monotonic() - began, 3)
    iterations = [{"iteration": r.iteration_number, "query_path": r.query_path, "compiled": r.compilation_successful,
                   "success": bool(agent._is_iteration_successful(r)), "vuln_results": r.vuln_num_results,
                   "fixed_results": r.fixed_num_results, "vuln_recall_method": r.vuln_recall_method,
                   "fixed_recall_method": r.fixed_recall_method, "vuln_evaluated": evaluated(r.vuln_eval_result),
                   "fixed_evaluated": evaluated(r.fixed_eval_result), "error": r.error,
                   "frozen": ctx.frozen.get(r.iteration_number)}
                  for r in agent.iteration_results]
    frozen, kept_from = kept(orig, iterations)
    feedback = {k: v for k, v in start.items() if k != "text"}
    if retest is not None:
        feedback["retest"] = {"success": bool(agent._is_iteration_successful(retest)), "error": retest.error,
                              "vuln_evaluated": evaluated(retest.vuln_eval_result),
                              "fixed_evaluated": evaluated(retest.fixed_eval_result)}
    summary = {"run_id": ctx.run_id, "cve": ctx.cve, "harness": ctx.harness, "model": ctx.model,
               "condition": ctx.condition, "stage": ctx.stage, "continued_from": orig["run_id"],
               "resumed": {**resumed, "feedback": feedback}, "allowance": allowance(ctx.limits, n),
               "windows": window_usage(ctx, ledger), "wall_s": wall_s, "tokens": ledger.run_usage(ctx.run_id),
               "max_iteration": n, "accepted": frozen is not None, "final_query": frozen and frozen["query"],
               "final_frozen": frozen, "kept_from": kept_from, "base_frozen": base_diagnostic(orig),
               "accepted_iteration": next((it["iteration"] for it in iterations if it["frozen"] == frozen), None)
               if frozen else None,
               "error_kind": ctx.stopped["error_kind"] if ctx.stopped else None, "stopped": ctx.stopped,
               "iterations": iterations, "invocations": ctx.invocations, "provenance": ctx.provenance}
    (ctx.run_dir / "run_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", required=True, help="the finished run to continue")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--windows", type=int, default=2)
    ap.add_argument("--stage", default="stage6-control")
    a = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    orig = json.loads((paths.runs / a.run / "run_summary.json").read_text())
    start = last_feedback(orig)
    prov = orig["provenance"]
    m = json.loads((paths.data / "data" / "subjects" / "manifests" / f"{orig['cve']}.json").read_text())
    corpus, diff = paths.data / "data" / "corpus" / "corpus-20261111", Path(prov["diff"]["path"])
    vuln_db, fixed_db = Path(m["vulnerable_db"]), Path(m["fixed_db"])
    name = collection(paths.runs / a.run / "corpus")
    ctx = prepare_run(paths, run_id=a.run_id, cve=orig["cve"], harness=orig["harness"], model=orig["model"],
                      condition=orig["condition"], stage=a.stage, corpus=corpus, vuln_db=vuln_db, fixed_db=fixed_db,
                      reasoning_effort=prov.get("reasoning_effort", "medium"))
    resumed = resume(ctx, paths.runs / a.run)
    ctx.provenance = {**provenance(ctx, corpus=corpus, vuln_db=vuln_db, fixed_db=fixed_db, diff=diff),
                      "continued_from": a.run}
    summary = continue_run(ctx, orig, start=start, name=name, resumed=resumed,
                           diff_text=diff.read_text(errors="replace"), n=a.windows, ledger=Ledger(paths.ledger),
                           caps=Caps(max_tokens_per_run=ctx.limits.get("run_total_tokens")))
    print(json.dumps({k: summary[k] for k in ("run_id", "accepted", "kept_from", "error_kind")}))
    return 0


if __name__ == "__main__":
    stop_on_signals()   # SIGTERM/SIGINT: stop the run's windows and CodeQL jobs, then exit (review S5-008)
    sys.exit(main())
