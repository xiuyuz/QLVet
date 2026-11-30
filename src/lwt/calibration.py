"""Stage 2 calibration pack: plumbing checks per candidate model (handoff §5).

Tiny exercises test plumbing, not real-world competence. Each exercise is one
agent invocation in a fresh workspace, with the tools a QLCoder run gets: the
pinned CodeQL LSP and chroma over a private copy of the frozen corpus. Its
output is checked deterministically:

- E0, MCP round trip: one diagnostic from the CodeQL LSP and three document
  ids from chroma, written to answer.json;
- E1, a syntactic query: two-argument ``java.io.File`` constructions;
- E2, a taint-tracking query: request parameter to a ``File`` constructor.

E1 and E2 are compiled and run on the explicit fixture FIX-PT-MIN-001, where
each must report exactly one result, at FileServer.java line 13, in every
version it is run on. Rows are appended to reports/calibration/plumbing.jsonl.

    python -m lwt.calibration --harness claude-code --model claude-haiku-5-5 --corpus CORPUS_DIR
"""

from __future__ import annotations

import argparse
import datetime
import json
import shutil
import sys
from dataclasses import asdict
from pathlib import Path

from lwt.budget import Caps, Ledger
from lwt.codeql_runner import CodeQLError, CodeQLRunner, DbRecord, DbSpec
from lwt.config import REPO_ROOT, LwtPaths
from lwt.harness import AgentRequest, AgentResult, load_cli_pins, run_agent
from lwt.mcp import chroma_client, mcp_servers
from lwt.provenance import tree_digest
from lwt.qlcoder_adapter import CLAUDE_DISALLOWED, CLAUDE_TOOLS

FIXTURE = REPO_ROOT / "fixtures" / "java" / "FIX-PT-MIN-001"
PROBE_QUERY = "select undefinedThing(42)\n"
EXPECTED_LOCATION = ("fixture/app/FileServer.java", 13)

PROMPTS = {
    "E0": """\
Two MCP servers are available.
1. `codeql` is a CodeQL language server. The file probe.ql in the current
   directory is a CodeQL query with an error. Use the codeql tools to get its
   diagnostics.
2. `chroma` is a document store. Query its collection `codeql_local_queries`
   with the text "zip slip archive extraction" and take the ids of the top 3
   results.
Write answer.json in the current directory with exactly this shape:
{"diagnostic": "<the first diagnostic message, verbatim>", "chroma_ids": ["<id>", "<id>", "<id>"]}
Do not modify probe.ql and do not write any other file.
""",
    "E1": """\
Write a CodeQL query for Java in the file two_arg_file.ql in the current
directory. It must be a `@kind problem` query, with @name and @id metadata,
that reports every expression constructing a `java.io.File` with exactly two
arguments, with the message "two-argument File". The directory already has
a qlpack.yml that depends on codeql/java-all. Use the codeql tools to make
sure the query compiles without errors. Reply with
QUERY_FILE_PATH: <absolute path of the query> when you are done.
""",
    "E2": """\
Write a CodeQL query for Java in the file param_to_file.ql in the current
directory. It must be a `@kind problem` query, with @name and @id metadata,
that uses the taint-tracking library to report each argument of a
`java.io.File` constructor call that is tainted by the return value of a call
to `getParameter` on a `javax.servlet.ServletRequest` (or a subtype). Select
the argument, with the message "request parameter reaches File". The
directory already has a qlpack.yml that depends on codeql/java-all. Use the
codeql tools to make sure the query compiles without errors. Reply with
QUERY_FILE_PATH: <absolute path of the query> when you are done.
""",
}
QUERY_FILES = {"E1": ("two_arg_file.ql", ("vulnerable",)), "E2": ("param_to_file.ql", ("vulnerable", "fixed"))}


def fixture_dbs(paths: LwtPaths, runner: CodeQLRunner) -> dict[str, DbRecord]:
    """Databases for both fixture versions (each source root is the version plus stubs/)."""
    dbs = {}
    for version in ("vulnerable", "fixed"):
        src = paths.data / "data" / "fixtures" / FIXTURE.name / version
        if not src.exists():
            shutil.copytree(FIXTURE / version / "src", src)
            shutil.copytree(FIXTURE / "stubs", src, dirs_exist_ok=True)
        dbs[version] = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record")))
    return dbs


def sarif_locations(sarif: Path) -> list[tuple[str, int]]:
    locs = []
    for run in json.loads(sarif.read_text())["runs"]:
        for r in run["results"]:
            pl = r["locations"][0]["physicalLocation"]
            locs.append((pl["artifactLocation"]["uri"], pl["region"]["startLine"]))
    return locs


def check_round_trip(workspace: Path, corpus_copy: Path) -> tuple[bool, str]:
    try:
        answer = json.loads((workspace / "answer.json").read_text())
    except (OSError, ValueError) as e:
        return False, f"no valid answer.json: {e}"
    diagnostic, ids = str(answer.get("diagnostic", "")), answer.get("chroma_ids")
    if "undefinedThing" not in diagnostic:
        return False, f"diagnostic does not name the unresolved predicate: {diagnostic[:200]!r}"
    if not isinstance(ids, list) or len(ids) != 3:
        return False, f"expected 3 chroma ids, got {ids!r}"
    # ids cannot be guessed: they must exist in the corpus
    found = chroma_client(corpus_copy).get_collection("codeql_local_queries").get(ids=ids)["ids"]
    if sorted(found) != sorted(ids):
        return False, f"ids not in the corpus: {sorted(set(ids) - set(found))}"
    if (workspace / "probe.ql").read_text() != PROBE_QUERY:
        return False, "probe.ql was modified"
    return True, "ok"


def check_query(workspace: Path, exercise: str, runner: CodeQLRunner, dbs: dict[str, DbRecord]) -> tuple[bool, str]:
    name, versions = QUERY_FILES[exercise]
    query = workspace / name
    if not query.is_file():
        return False, f"{name} was not written"
    detail = []
    for version in versions:
        try:
            locs = sarif_locations(runner.analyze(dbs[version], query).sarif_path)
        except CodeQLError as e:
            return False, f"{version}: {e.kind.value}: {e}"
        if locs != [EXPECTED_LOCATION]:
            return False, f"{version}: results at {locs}, expected {[EXPECTED_LOCATION]}"
        detail.append(f"{version} ok")
    return True, "; ".join(detail)


def run_pack(paths: LwtPaths, *, harness: str, model: str, corpus: Path, run_id: str,
             exercises: tuple[str, ...] = ("E0", "E1", "E2"), reasoning_effort: str = "medium") -> list[dict]:
    run_dir = paths.runs / run_id
    if run_dir.exists():
        raise FileExistsError(f"run {run_id} already exists")
    run_dir.mkdir(parents=True)
    corpus_copy = run_dir / "corpus"
    shutil.copytree(corpus / "chroma", corpus_copy)
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    dbs = fixture_dbs(paths, runner)
    ledger, pins = Ledger(paths.ledger), load_cli_pins(paths)
    rows = []
    for ex in exercises:
        ws = run_dir / f"work-{ex}"
        ws.mkdir()
        shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", ws / "qlpack.yml")
        if ex == "E0":
            (ws / "probe.ql").write_text(PROBE_QUERY)
        servers = mcp_servers(paths, workspace=ws, corpus_copy=corpus_copy, corpus_home=corpus / "home",
                              private=run_dir / f"mcp-{ex}")
        req = AgentRequest(harness=harness, model=model, prompt=PROMPTS[ex], run_id=run_id, workspace=ws,
                           stage="stage2-calibration", role=f"calibration-{ex}", task_id=f"calibration-{ex}",
                           condition="calibration", mcp_servers=servers,
                           builtin_tools=CLAUDE_TOOLS if harness == "claude-code" else (),
                           disallowed_tools=CLAUDE_DISALLOWED,
                           max_turns=30, timeout_s=1200,
                           reasoning_effort=reasoning_effort)
        res: AgentResult = run_agent(req, paths=paths, ledger=ledger, caps=Caps(), pins=pins)
        if res.error_kind is not None:
            passed, detail = False, f"agent error: {res.error_kind.value}; {'; '.join(res.violations)}"
        elif ex == "E0":
            passed, detail = check_round_trip(ws, corpus_copy)
        else:
            passed, detail = check_query(ws, ex, runner, dbs)
        rows.append({"date": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                     "run_id": run_id, "harness": harness, "model": model, "exercise": ex, "passed": passed,
                     "detail": detail, "error_kind": res.error_kind.value if res.error_kind else None,
                     "timed_out": res.timed_out, "duration_s": round(res.duration_s, 1),
                     "models_seen": sorted(res.models_seen), "invocation_id": res.invocation_id,
                     "usage": {k: v for k, v in asdict(res.usage).items() if k != "raw"} if res.usage else None})
    out = REPO_ROOT / "reports" / "calibration" / "plumbing.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("a") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--harness", choices=["claude-code", "codex"], required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--corpus", type=Path, required=True)
    ap.add_argument("--run-id")
    ap.add_argument("--exercises", default="E0,E1,E2")
    ap.add_argument("--reasoning-effort", default="medium")
    args = ap.parse_args(argv)
    run_id = args.run_id or f"cal-{args.model}-{datetime.datetime.now():%Y%m%d-%H%M%S}"
    rows = run_pack(LwtPaths.from_env(), harness=args.harness, model=args.model, corpus=args.corpus, run_id=run_id,
                    exercises=tuple(args.exercises.split(",")), reasoning_effort=args.reasoning_effort)
    for r in rows:
        print(f"{r['model']} {r['exercise']}: {'PASS' if r['passed'] else 'FAIL'} ({r['duration_s']}s) {r['detail']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
