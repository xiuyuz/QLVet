"""QLCoder–Claude Code / QLCoder–Codex, adapted and budgeted (D-004, D-021).

Upstream QLCoder's own orchestrator, prompts, Phase 2 AST extraction,
evaluation and feedback run unchanged from a per-run copy of the pinned
upstream tree. Only the agent backend is ours:

- The agent runs through ``lwt.harness``: pinned CLI, clean harness,
  CLI-native confinement. Its workspace is separate from upstream's output
  directory, so upstream's logs and evaluation files, which name the target
  methods, never reach it. Prompt paths are rewritten to the workspace, and
  the agent's ``.ql`` queries and ``.qll`` libraries are copied back, with
  their layout, for upstream to evaluate.
- MCP servers: the pinned CodeQL LSP MCP (with the D-023 diagnostics patch),
  and chroma-mcp over a per-run copy of the frozen retrieval corpus that keeps
  only this CVE's NVD record. Both are Landlock-confined (lwt.mcp). No state
  crosses between runs.
- Upstream's own `codeql` calls go through ``lwt.codeql_wrapper``: the
  machine-wide CodeQL lock, explicit threads and RAM, a timeout, a run-private
  HOME (D-030), and no job outliving its caller.
- Limits come from ``configs/project.yaml``: turns and timeout per context
  window, and the run's wall clock and token total. An isolation violation,
  a rate limit or an exhausted run budget ends the run with that error kind;
  it is never a negative result.
- Claude's tool policy is upstream's, with TodoWrite mapped to the pinned
  CLI's task-list tools (D-026).
- Two upstream defects are corrected:
  - an iteration counts as accepted only if both evaluations actually ran:
    neither upstream's failure placeholder nor its empty stand-in SARIF may
    read as a clean version (D-031, review S2-001);
  - the global ``pkill`` cleanup is disabled.
- Memory conditions (M, RM, VS, RM_RANDOM; docs/STAGE5_DESIGN.md §7) get one
  declared input more than Q, from a frozen library (``--library``, which Q
  and R refuse). Before Phase 1 and the run's clock, ``lwt.memory.plan``
  selects what to offer. When Phase 3 starts, the offered file goes to the
  workspace root, and every Phase 3 prompt carries one section before its
  trailing ``## CRITICAL:`` headings. Phases 1 and 2, the tools, limits and
  harness requests are Q's; on fallback the prompts are Q's byte for byte.
  The library's digest is checked again at the end: a change makes the run
  an isolation violation.

Upstream reads its configuration from the environment at import time, so run
one process per QLCoder run:

    python -m lwt.qlcoder_adapter --run-id ID --cve CVE-... --harness claude-code \\
        --model claude-haiku-5-5 --vuln-db DB --fixed-db DB --diff FIX.diff --corpus CORPUS_DIR \\
        [--library NAME --block B --replicate K]
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import logging
import os
import shutil
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from lwt import memory
from lwt.budget import BudgetError, Caps, Ledger, Usage
from lwt.config import EXTRA_DATA, REPO_ROOT, LwtPaths, load_project_config
from lwt.harness import AgentRequest, load_cli_pins, run_agent
from lwt.mcp import chroma_client, mcp_servers
from lwt.process import STOP, Stopped, stop_on_signals
from lwt.provenance import code_state, file_sha256, tree_digest
from lwt.qlfiles import agent_files, freeze_query, mirror  # noqa: F401  (agent_files: re-exported for scripts)
from lwt.schemas import ErrorKind

# Upstream ClaudeBackend's tool policy (claude_backend.py, full mode). The
# pinned Claude Code 2.1.322 has no TodoWrite; its task-list tools replace it
# (D-026).
CLAUDE_TOOLS = ("TaskCreate", "TaskGet", "TaskList", "TaskUpdate", "Read", "Write", "Glob", "Grep", "Edit")
CLAUDE_DISALLOWED = tuple(f"mcp__chroma__chroma_{t}" for t in (
    "list_collections", "modify_collection", "delete_collection", "add_documents", "update_documents", "delete_documents"))


@dataclass
class MemoryInput:
    """A memory run's declared input (D-013; STAGE5_DESIGN §7): the frozen library, what lwt.memory.plan selected
    from it before Phase 1, and the run's memory events. FILES holds each seeded file's SHA-256 as last seen (None
    once deleted); OVERHEAD the pre-run checks, charged as memory cost (§6)."""
    library: memory.Library
    selection: memory.Selection
    events: memory.Events
    files: dict[str, str | None] = field(default_factory=dict)
    overhead: dict = field(default_factory=dict)


@dataclass
class RunContext:
    paths: LwtPaths
    run_id: str
    cve: str
    harness: str
    model: str
    condition: str
    stage: str
    run_dir: Path
    workspace: Path
    corpus: Path
    corpus_home: Path
    mcp_servers: dict[str, Any]
    reasoning_effort: str = "medium"
    limits: dict = field(default_factory=lambda: dict(load_project_config()["limits"]))
    deadline: float | None = None        # time.monotonic() by which the run's agent windows must end
    stopped: dict | None = None          # why the run ended early, if it did
    provenance: dict | None = None
    handed: set = field(default_factory=set)   # QL files last mirrored to upstream's directory
    invocations: list[dict] = field(default_factory=list)
    memory: MemoryInput | None = None    # memory conditions only; None for Q and R
    frozen: dict = field(default_factory=dict)   # iteration -> its compiled query's pack, frozen as evaluated (S6R-001)
    extra_target: dict | None = None     # what an extra target's run copies were given (D-075), else None


class RunStopped(RuntimeError):
    """Ends the whole run. Upstream's top-level handler catches it and returns its message as the run's error."""


def stop(ctx: RunContext, kind: ErrorKind, reason: str) -> RunStopped:
    ctx.stopped = {"error_kind": kind.value, "reason": reason}
    return RunStopped(f"{kind.value}: {reason}")


def codeql_sarif(path: Path) -> bool:
    """SARIF that CodeQL wrote, not upstream's stand-in ``{"runs": [{"results": []}]}`` for a failed analyze."""
    try:
        runs = json.loads(path.read_text())["runs"]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return bool(runs) and all(((r.get("tool") or {}).get("driver") or {}).get("name") == "CodeQL" for r in runs)


def keep_only_own_nvd(corpus_copy: Path, cve: str, collection: str = "nist_cve_cache") -> None:
    """A run's corpus copy keeps only its own CVE's NVD record (audit §10.6)."""
    col = chroma_client(corpus_copy).get_collection(collection)
    others = [i for i in col.get(include=[])["ids"] if i != cve]
    if others:
        col.delete(ids=others)


EXTRA_NVD = EXTRA_DATA / "nvd"     # an extra target's pinned NVD record (scripts/pin_extra_nvd.py; D-075)


def supply_extra_rows(upstream_copy: Path, cve: str) -> dict[str, int]:
    """An extra target outside upstream's benchmark (D-075): its reviewed rows of configs/extra_targets/fix_info.csv
    and project_info.csv appended, in upstream's columns, to the same files of the run's upstream copy, where
    upstream's QueryEvaluator reads the fix methods that accept or reject a query (review EX-001). The pristine tree
    is never written, and an upstream CVE, which has no row there, gets nothing. The rows appended, per file."""
    added = {}
    for name in ("fix_info.csv", "project_info.csv"):
        extra = EXTRA_DATA / name
        if not extra.exists():
            continue
        with extra.open(newline="") as f:
            rows = [r for r in csv.DictReader(f) if r["cve_id"] == cve]
        if not rows:
            continue
        target = upstream_copy / "data" / name
        with target.open(newline="") as f:
            header = next(csv.reader(f))
        text = target.read_text()
        out = io.StringIO()
        csv.DictWriter(out, fieldnames=header, lineterminator="\n").writerows(rows)
        target.write_text(text + ("" if text.endswith("\n") else "\n") + out.getvalue())
        added[name] = len(rows)
    return added


def add_pinned_nvd(corpus_copy: Path, cve: str, collection: str = "nist_cve_cache") -> dict | None:
    """An extra target's pinned NVD record (D-075) added to the run's corpus copy, after keep_only_own_nvd, as the
    frozen corpus holds each upstream CVE's (D-025; review EX-002): upstream's own document and metadata, and the
    embedding of the corpus's pinned model, all computed when the record was pinned. None for a CVE without one."""
    pin = EXTRA_NVD / f"{cve}.json"
    if not pin.exists():
        return None
    rec = json.loads(pin.read_text())
    chroma_client(corpus_copy).get_collection(collection).add(
        ids=[rec["id"]], documents=[rec["document"]], metadatas=[rec["metadata"]], embeddings=[rec["embedding"]])
    return {"path": str(pin.relative_to(REPO_ROOT)), "sha256": file_sha256(pin)}


def prepare_run(paths: LwtPaths, *, run_id: str, cve: str, harness: str, model: str, condition: str, stage: str,
                corpus: Path, vuln_db: Path, fixed_db: Path, reasoning_effort: str = "medium") -> RunContext:
    run_dir = paths.runs / run_id
    if run_dir.exists():
        raise FileExistsError(f"run {run_id} already exists; a new replicate needs a new run id")
    workspace = run_dir / "work"
    workspace.mkdir(parents=True)
    shutil.copytree(REPO_ROOT / "upstream" / "qlcoder", run_dir / "qlcoder",
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(corpus / "chroma", run_dir / "corpus")
    keep_only_own_nvd(run_dir / "corpus", cve)
    rows, nvd = supply_extra_rows(run_dir / "qlcoder", cve), add_pinned_nvd(run_dir / "corpus", cve)   # D-075
    shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", workspace / "qlpack.yml")
    dbs = run_dir / "dbs"
    dbs.mkdir()
    (dbs / f"{cve}-vul").symlink_to(vuln_db.resolve())   # upstream keys its caches on "vul" in the path
    (dbs / f"{cve}-fix").symlink_to(fixed_db.resolve())
    servers = mcp_servers(paths, workspace=workspace, corpus_copy=run_dir / "corpus", corpus_home=corpus / "home",
                          private=run_dir / "mcp")
    return RunContext(paths=paths, run_id=run_id, cve=cve, harness=harness, model=model, condition=condition,
                      stage=stage, run_dir=run_dir, workspace=workspace, corpus=run_dir / "corpus",
                      corpus_home=corpus / "home", mcp_servers=servers, reasoning_effort=reasoning_effort,
                      extra_target={"rows": rows, "nvd": nvd} if rows or nvd else None)


def fail_on_stand_in_sarif(subagent_cls) -> None:
    """Upstream answers a failed `database analyze` with an empty stand-in SARIF and reports the query run
    as successful, so a failed fixed-version analysis read as clean (review S2-001). Patched, the failure
    fails the query run, and the evaluation stays upstream's failure placeholder (see evaluated)."""
    upstream_generate_sarif = subagent_cls._generate_sarif

    async def generate_sarif(self, query_path, database_path, sarif_path):
        await upstream_generate_sarif(self, query_path, database_path, sarif_path)
        if not codeql_sarif(Path(sarif_path)):
            raise RuntimeError(f"database analyze failed for {database_path}: no CodeQL SARIF")

    subagent_cls._generate_sarif = generate_sarif


def hand_back(ctx: RunContext, phase: str, res, ws: Path, out_dir: Path) -> None:
    """After an agent window: record it; end the run on an isolation violation, a rate limit or an
    exhausted run budget; otherwise mirror the agent's queries and libraries to upstream's directory.

    A contaminated window's output is never used (D-013, review S2-002). A rate limit would fail every
    later window, which must not read as a negative result. A window that ran into the run's token total
    or wall clock ends the run as `budget` (review S2-005); a window's own timeout or turn limit only
    ends the window, as upstream's limits do.
    """
    ctx.invocations.append({"phase": phase, "invocation_id": res.invocation_id,
                            "error_kind": res.error_kind.value if res.error_kind else None,
                            "stopped_by": res.stopped_by, "violations": res.violations, "timed_out": res.timed_out,
                            "events": str(res.events_path), "duration_s": res.duration_s})
    if res.error_kind is ErrorKind.ISOLATION_VIOLATION:
        raise stop(ctx, ErrorKind.ISOLATION_VIOLATION, "; ".join(res.violations) or str(res.stopped_by))
    if res.error_kind is ErrorKind.RATE_LIMITED:
        raise stop(ctx, ErrorKind.RATE_LIMITED, str(res.stopped_by or "rate limited"))
    if res.error_kind is ErrorKind.BUDGET and (res.stopped_by or "").startswith("token budget"):
        raise stop(ctx, ErrorKind.BUDGET, f"run token total: {res.stopped_by}")
    if ctx.deadline is not None and time.monotonic() >= ctx.deadline:
        raise stop(ctx, ErrorKind.BUDGET, "run wall clock exhausted")
    ctx.handed = mirror(ws, out_dir, ctx.handed)      # deletions too, so upstream compiles what the agent has
    if ctx.memory:
        file_events(ctx, phase, res.invocation_id, ws)


# -- memory runs (docs/STAGE5_DESIGN.md §6–§8) -------------------------------------------------------------------------

def plan_memory(ctx: RunContext, lib: memory.Library, diff_text: str, *, block: str | None,
                replicate: int | None, public_only: bool = False) -> MemoryInput:
    """Retrieval, applicability and the offer (§5–§7), in our code before Phase 1 and before the run's clock
    starts; their analyses and wall time are memory overhead. The selection goes to runs/<id>/memory/
    selection.json, outside the workspace: the agent only ever sees the Selection's files and section. Its offers
    are recorded as the run summary records them, so a run that dies before its summary still gets its use events.
    PUBLIC_ONLY: the recognizer sees the public reference pair only (Stage 6's control, design review S6-003)."""
    from lwt.memory_run import load_split, recognizer, settings
    out = ctx.run_dir / "memory"
    out.mkdir(parents=True, exist_ok=True)
    events = memory.Events(ctx.run_dir / "memory_events.jsonl", {
        "run_id": ctx.run_id, "unit": ctx.run_id, "task_id": ctx.cve, "condition": ctx.condition, "block": block,
        "replicate": replicate, "library": lib.digest})
    start = time.monotonic()
    selection = memory.plan(lib, diff=diff_text, target=ctx.cve, subjects=load_split(),
                            check=recognizer(ctx.paths, ctx.cve, out / "check", public_only=public_only), events=events,
                            groups=tuple(settings()["groups"]), top=int(ctx.limits["max_retrieved_components"]),
                            budget=int(ctx.limits["memory_token_budget"]))
    overhead = {"analyses": 2 * len(selection.retrieval["retrieved"]), "wall_s": round(time.monotonic() - start, 3)}
    (out / "selection.json").write_text(json.dumps({
        "library": lib.path.name, "digest": lib.digest, "offered": _offered(selection),
        "retrieval_snapshot": selection.retrieval_snapshot, "section_tokens": memory.tokens(selection.section),
        "overhead": overhead, "retrieval": selection.retrieval}, indent=2, default=str))
    return MemoryInput(lib, selection, events, overhead=overhead)


def _offered(selection: memory.Selection) -> list[dict]:
    return [{"component": c, "file": f, "code_hash": h} for c, f, h in selection.offers]


def with_memory(ctx: RunContext, prompt: str) -> str:
    """A Phase 3 prompt with the memory section before its trailing `## CRITICAL:` headings; the prompt itself for
    Q and R, and on fallback (§7.1)."""
    return memory.with_section(prompt, ctx.memory.selection.section) if ctx.memory else prompt


def seed_memory(ctx: RunContext) -> None:
    """As Phase 3 starts, after Phase 1 and the AST extraction: each offered file goes to the workspace root, beside
    upstream's qlpack.yml and byte-identical to the frozen version, so `import ContainmentGuard` resolves for the
    language server, hand_back mirrors it to upstream's evaluator, and freezing and result keys include it (§7.1).
    The `seeded` event names the window before it, so the record shows that Phase 1 ran without memory."""
    if not ctx.memory:
        return
    before = ctx.invocations[-1] if ctx.invocations else {}
    for component, name, code_hash in ctx.memory.selection.offers:
        path = ctx.workspace / name
        path.write_bytes(ctx.memory.selection.files[name].encode())
        ctx.memory.files[name] = file_sha256(path)
        ctx.memory.events.log("seeded", {"path": str(path), "sha256": ctx.memory.files[name],
                                         "after_phase": before.get("phase"),
                                         "after_invocation": before.get("invocation_id")},
                              component=component, code_hash=code_hash, phase="phase3")


def file_events(ctx: RunContext, phase: str, invocation_id: str, ws: Path) -> None:
    """After a clean window: whether it adapted, deleted or restored a seeded file (§8.1). The agent edits only its
    workspace copy; the library stays as frozen."""
    for component, name, code_hash in ctx.memory.selection.offers:
        if name not in ctx.memory.files:                # not seeded yet: Phase 1
            continue
        before = ctx.memory.files[name]
        change = memory.file_event(ws / name, before, code_hash)
        if change:
            event, ctx.memory.files[name] = change
            ctx.memory.events.log(event, {"before": before, "after": change[1]}, component=component,
                                  code_hash=code_hash, phase=phase, invocation_id=invocation_id)


def end_memory(ctx: RunContext, iterations: list[dict], final: dict | None) -> dict:
    """The end of a memory run (§4, §8.1): for each offered component an `imported` event per iteration and the
    `final` event; then the library's digest is checked again. A library changed mid-run makes the run an
    isolation violation (★), and nothing from it is frozen or attributed. Returns summary["memory"]."""
    m = ctx.memory
    for component, name, code_hash in m.selection.offers:
        for it in iterations:
            query = Path(it["query_path"]) if it.get("query_path") else None
            text = query.read_text() if query and query.exists() else None
            m.events.log("imported", {"iteration": it["iteration"], "accepted": it["success"],
                                      "query_sha256": file_sha256(query) if text is not None else None,
                                      "imports": text is not None and memory.imports(text)},
                         component=component, code_hash=code_hash)
        m.events.log("final", {"accepted": final is not None, "final_query": final["query_path"] if final else None,
                               "file_sha256": m.files.get(name), "library_digest": tree_digest(m.library.path)},
                     component=component, code_hash=code_hash)
    violation = memory.end_check(m.library)
    if violation and not ctx.stopped:
        ctx.stopped = violation
    return {"library": m.library.path.name, "digest": m.library.digest, "offered": _offered(m.selection),
            "retrieval_snapshot": m.selection.retrieval_snapshot, "files": m.files, "end_check": violation,
            "overhead": m.overhead, "events": str(m.events.path)}


def configure_upstream(ctx: RunContext) -> None:
    """Environment that upstream's config.py reads at import, then the import path.

    Upstream runs `codeql` itself (evaluation, AST extraction, cleanup). A
    launcher for lwt.codeql_wrapper, first on PATH, runs it under the
    machine-wide CodeQL lock with the configured resources (review S2-003).
    """
    codeql_home = ctx.paths.tools / "codeql-2.22.2" / "codeql"
    bin_dir = ctx.run_dir / "bin"
    bin_dir.mkdir(exist_ok=True)
    home = ctx.run_dir / "codeql-home"            # CodeQL's caches go to the run, never to ~/.codeql
    home.mkdir(exist_ok=True)
    execution = load_project_config()["execution"]
    cfg = bin_dir / "codeql-wrapper.json"
    cfg.write_text(json.dumps({"codeql": str(codeql_home / "codeql"), "lock": str(ctx.paths.cache / "codeql.lock"),
                               "home": str(home), "threads": execution["codeql_threads"],
                               "ram_mb": execution["codeql_ram_mb"], "timeout_s": execution["codeql_call_timeout_s"],
                               "slots": execution["max_codeql_concurrency"]}))
    wrapper = bin_dir / "codeql"
    wrapper.write_text(f'#!/bin/sh\nexec {sys.executable} -I {REPO_ROOT / "src" / "lwt" / "codeql_wrapper.py"} '
                       f'{cfg} "$@"\n')
    wrapper.chmod(0o755)
    os.environ.update({
        "CHROMA_DB_PATH": str(ctx.corpus),
        "CODEQL_HOME": str(codeql_home),
        "CODEQL_PATH": str(wrapper),
        "CODEQL_LSP_MCP_PATH": str(ctx.paths.tools / "src" / "codeql-lsp-mcp"),
        "SECURITY_QLPACK_PATH": str(codeql_home / "qlpacks/codeql/java-queries/1.6.1/Security/CWE"),
        "LIBRARY_QLPACK_PATH": str(codeql_home / "qlpacks/codeql/java-all/7.4.0/semmle/code/java"),
        "ANONYMIZED_TELEMETRY": "False",
        "PATH": f"{bin_dir}:{codeql_home}:{os.environ.get('PATH', '/usr/bin:/bin')}",
    })
    os.environ.pop("CHROMA_HOST", None)
    upstream = ctx.run_dir / "qlcoder"
    sys.path[:0] = [str(upstream / "src"), str(upstream)]
    # The orchestrator's own Chroma client embeds with the corpus's pinned model copy.
    from chromadb.utils.embedding_functions.onnx_mini_lm_l6_v2 import ONNXMiniLM_L6_V2
    ONNXMiniLM_L6_V2.DOWNLOAD_PATH = ctx.corpus_home / ".cache" / "chroma" / "onnx_models" / ONNXMiniLM_L6_V2.MODEL_NAME


def evaluated(ev) -> bool:
    """An evaluation that actually ran. On failure (a CodeQL error or timeout) upstream returns a
    placeholder with no results and an empty `full_result`, which must never read as a clean version.
    A failed `database analyze` reaches this placeholder too: build_agent makes it a failed query run."""
    return (ev is not None and bool(getattr(ev, "full_result", None)) and "error" not in ev.full_result
            and getattr(ev, "total_fixed_methods", 0) > 0)


def transcript_text(events_path: Path, harness: str) -> str:
    """All assistant text of an invocation (upstream scans it for QUERY_FILE_PATH)."""
    parts = []
    if not events_path.exists():
        return ""
    for line in events_path.read_text(errors="replace").splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if harness == "claude-code" and ev.get("type") == "assistant":
            parts += [b.get("text", "") for b in ev.get("message", {}).get("content", []) if b.get("type") == "text"]
        elif harness == "claude-code" and ev.get("type") == "result" and ev.get("result"):
            parts.append(str(ev["result"]))
        elif harness == "codex" and ev.get("type") == "item.completed" and (ev.get("item") or {}).get("type") == "agent_message":
            parts.append(ev["item"].get("text", ""))
    return "\n".join(p for p in parts if p)


def _usage_dict(u: Usage | None) -> dict:
    """Upstream's per-window usage shape; our ledger is authoritative."""
    u = u or Usage(0, 0, 0, 0)
    return {"total_cost_usd": 0.0, "total_input_tokens": u.input_tokens, "total_cache_creation_tokens": u.cache_write_tokens,
            "total_cache_read_tokens": u.cache_read_tokens, "total_output_tokens": u.output_tokens,
            "total_reasoning_tokens": u.reasoning_tokens, "sessions_count": 1, "parsing_errors": []}


def build_agent(ctx: RunContext, ledger: Ledger, caps: Caps, max_iteration: int):
    """Upstream's orchestrator with our backend (imports upstream; call configure_upstream first)."""
    from agent_backends.claude_backend import ClaudeBackend
    from agent_backends.codex_backend import CodexBackend
    from ql_agent import QLAgentIterative
    from query_subagents_evaluation import QueryExecutionSubagent

    pins = load_cli_pins(ctx.paths)
    fail_on_stand_in_sarif(QueryExecutionSubagent)

    class LwtBackend:
        """Mixin: upstream prompts, our harness."""

        def setup_workspace(self, output_dir, task):          # no .mcp.json, no ~/.codex/config.toml
            return None

        def parse_usage(self, stdout):
            return getattr(self, "_last_usage", _usage_dict(None))

        def extract_text_output(self, stdout):
            return stdout

        async def cleanup(self):
            return None

        async def execute_prompt(self, prompt, env, cwd, phase_name):
            out_dir = Path(cwd).resolve()
            ws = ctx.workspace.resolve()
            prompt = prompt.replace(str(out_dir), str(ws))
            timeout_s = float(ctx.limits["context_window_timeout_s"])
            if ctx.deadline is not None:                       # no window starts or runs past the run's wall clock
                left = ctx.deadline - time.monotonic()
                if left <= 0:
                    raise stop(ctx, ErrorKind.BUDGET, "run wall clock exhausted")
                timeout_s = min(timeout_s, left)
            req = AgentRequest(harness=ctx.harness, model=ctx.model, prompt=prompt, run_id=ctx.run_id,
                               workspace=ws, stage=ctx.stage, role=phase_name, task_id=ctx.cve,
                               condition=ctx.condition, mcp_servers=ctx.mcp_servers,
                               builtin_tools=CLAUDE_TOOLS if ctx.harness == "claude-code" else (),
                               disallowed_tools=CLAUDE_DISALLOWED,
                               max_turns=int(ctx.limits["max_turns_per_context_window"]), timeout_s=timeout_s,
                               reasoning_effort=ctx.reasoning_effort)
            try:
                res = await asyncio.to_thread(run_agent, req, paths=ctx.paths, ledger=ledger, caps=caps, pins=pins)
            except BudgetError as e:                            # the run's token or invocation cap
                raise stop(ctx, ErrorKind.BUDGET, str(e)) from e
            hand_back(ctx, phase_name, res, ws, out_dir)
            text = transcript_text(res.events_path, ctx.harness).replace(str(ws), str(out_dir))
            self._last_usage = _usage_dict(res.usage)
            # Upstream evaluates a window's query only after exit code 0. The audit (§10.4) requires
            # evaluating a declared query whatever the CLI's exit status (turn limit, timeout, CLI error).
            return {"stdout": text, "stderr": res.stderr_path.read_text(errors="replace")[-4000:],
                    "returncode": 0, "api_usage": self._last_usage}

        def create_phase3_initial_prompt(self, *args, **kwargs):     # upstream's prompt, plus memory's section
            return with_memory(ctx, super().create_phase3_initial_prompt(*args, **kwargs))

        def create_refinement_prompt(self, *args, **kwargs):
            return with_memory(ctx, super().create_refinement_prompt(*args, **kwargs))

    class LwtClaudeBackend(LwtBackend, ClaudeBackend):
        pass

    class LwtCodexBackend(LwtBackend, CodexBackend):
        pass

    class LwtQLAgent(QLAgentIterative):
        async def cleanup_mcp_servers(self):                    # upstream: global pkill -f; ours: process groups
            self.logger.info("upstream MCP cleanup disabled (run-owned process groups)")

        async def _run_iterative_phase3(self, *args, **kwargs):     # after Phase 1 and the AST extraction
            seed_memory(ctx)
            return await super()._run_iterative_phase3(*args, **kwargs)

        def _is_iteration_successful(self, r):                 # audit §10.4: both evaluations must have run
            if not (evaluated(r.vuln_eval_result) and evaluated(r.fixed_eval_result)):
                return False
            return super()._is_iteration_successful(r)

        async def _test_iteration_query(self, *args, **kwargs):    # what was evaluated, before the next window
            r = await super()._test_iteration_query(*args, **kwargs)
            ctx.frozen[r.iteration_number] = snapshot(ctx, r)
            return r

    agent_type = "claude" if ctx.harness == "claude-code" else "codex"
    agent = LwtQLAgent(working_dir=str(ctx.run_dir / "qlcoder"), agent_type=agent_type, model=ctx.model)
    backend_cls = LwtClaudeBackend if agent_type == "claude" else LwtCodexBackend
    agent.backend = backend_cls(ctx.model, agent.logger, ablation_mode="full")
    return agent


def snapshot(ctx: RunContext, r) -> dict | None:
    """The complete pack of iteration R's compiled query (the query and every library beside it in upstream's
    directory), frozen under runs/<id>/frozen/iter-<n> as its evaluation ends, before another window can change any of
    it (review S6R-001): the bytes that a retained result (a pass, or the last compiling query) refers to. None if the
    iteration has no compiled query."""
    if not (r.query_path and r.compilation_successful and Path(r.query_path).is_file()):
        return None
    out = ctx.run_dir / "frozen" / f"iter-{r.iteration_number}"
    shutil.rmtree(out, ignore_errors=True)
    query = freeze_query(Path(r.query_path), out)
    return {"query": str(query), "hash": file_sha256(query), "pack_digest": tree_digest(out)}


def db_identity(db: Path) -> dict:
    """A cached database's key, source digest and content digest (lwt.codeql_runner's LWT_DB.json)."""
    meta = json.loads((db.resolve().parent / "LWT_DB.json").read_text())
    return {"key": meta["key"], "source_digest": meta["spec"]["source_digest"],
            "content_sha256": meta.get("content_sha256")}


def provenance(ctx: RunContext, *, corpus: Path, vuln_db: Path, fixed_db: Path, diff: Path | None = None) -> dict:
    """What produced this run (review S2-009): our code and configuration, the corpus, the databases, the diff the
    agent got (D-047), and a memory run's library."""
    pin = load_cli_pins(ctx.paths)[ctx.harness]
    out = {"code": code_state(REPO_ROOT),
           "upstream_qlcoder": json.loads((REPO_ROOT / "upstream" / "PROVENANCE.json").read_text())["qlcoder"]["commit"],
           "cli": {"harness": ctx.harness, "version": pin.version},
           "model": ctx.model, "reasoning_effort": ctx.reasoning_effort, "limits": ctx.limits,
           "corpus_manifest_sha256": file_sha256(corpus / "MANIFEST.json"),
           "databases": {"vulnerable": db_identity(vuln_db), "fixed": db_identity(fixed_db)},
           "diff": {"path": str(diff), "sha256": file_sha256(diff)} if diff else None}
    if ctx.memory:
        out["library"] = {"name": ctx.memory.library.path.name, "digest": ctx.memory.library.digest}
    if ctx.extra_target:                     # D-075: only an extra target's records carry this key
        out["extra_target"] = ctx.extra_target
    return out


def run(ctx: RunContext, *, diff_text: str, max_iteration: int, ledger: Ledger, caps: Caps) -> dict:
    configure_upstream(ctx)
    if ctx.limits.get("run_wall_clock_s"):
        ctx.deadline = time.monotonic() + float(ctx.limits["run_wall_clock_s"])
    from config import AST_CACHE, NVD_CACHE
    from data_types import VulnAnalysisTask

    agent = build_agent(ctx, ledger, caps, max_iteration)
    task = VulnAnalysisTask(vuln_db_path=str(ctx.run_dir / "dbs" / f"{ctx.cve}-vul"),
                            fixed_db_path=str(ctx.run_dir / "dbs" / f"{ctx.cve}-fix"),
                            fix_commit_diff=diff_text, cve_id=ctx.cve, output_dir="output",
                            max_iteration=max_iteration, model=ctx.model, ast_cache=AST_CACHE, nvd_cache=NVD_CACHE)
    result = asyncio.run(agent.run_iterative_analysis(task, use_cache=True))
    if STOP.is_set():   # upstream may have gone on after its CodeQL calls were killed: no summary (review S5-008)
        raise Stopped(f"{ctx.run_id}: synthesis stopped by the operator; no run summary")
    iterations = []
    for r in agent.iteration_results:
        iterations.append({"iteration": r.iteration_number, "query_path": r.query_path,
                           "compiled": r.compilation_successful, "success": bool(agent._is_iteration_successful(r)),
                           "vuln_results": r.vuln_num_results, "fixed_results": r.fixed_num_results,
                           "vuln_recall_method": r.vuln_recall_method, "fixed_recall_method": r.fixed_recall_method,
                           "vuln_evaluated": evaluated(r.vuln_eval_result),
                           "fixed_evaluated": evaluated(r.fixed_eval_result), "error": r.error,
                           "frozen": ctx.frozen.get(r.iteration_number)})
    final = next((it for it in iterations if it["success"]), None)
    memory_summary = end_memory(ctx, iterations, final) if ctx.memory else None   # may stop the run (§4)
    summary = {"run_id": ctx.run_id, "cve": ctx.cve, "harness": ctx.harness, "model": ctx.model,
               "condition": ctx.condition, "stage": ctx.stage, "max_iteration": max_iteration,
               "accepted": final is not None, "accepted_iteration": final["iteration"] if final else None,
               "final_query": final["query_path"] if final else None,
               "final_frozen": final["frozen"] if final else None,
               "error_kind": ctx.stopped["error_kind"] if ctx.stopped else None, "stopped": ctx.stopped,
               "iterations": iterations, "invocations": ctx.invocations, "upstream_error": result.get("error"),
               "analysis_dir": result.get("analysis_dir"), "provenance": ctx.provenance,
               **({"memory": memory_summary} if ctx.memory else {})}
    if final and final["query_path"]:
        shutil.copy2(final["query_path"], ctx.run_dir / "final.ql")
    (ctx.run_dir / "run_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--cve", required=True)
    ap.add_argument("--harness", choices=["claude-code", "codex"], required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--vuln-db", type=Path, required=True)
    ap.add_argument("--fixed-db", type=Path, required=True)
    ap.add_argument("--diff", type=Path, required=True)
    ap.add_argument("--corpus", type=Path, required=True)
    ap.add_argument("--max-iteration", type=int, default=load_project_config()["limits"]["max_iterations"])
    ap.add_argument("--condition", default="Q")
    ap.add_argument("--stage", default="stage2-calibration")
    ap.add_argument("--reasoning-effort", default="medium")
    ap.add_argument("--library", default=None, help="a frozen library: memory conditions only (STAGE5_DESIGN §7)")
    ap.add_argument("--block", default=None, help="the library's block, for the memory events")
    ap.add_argument("--replicate", type=int, default=None, help="for the memory events")
    ap.add_argument("--public-reference", action="store_true",
                    help="memory's recognizer sees the public reference pair only (Stage 6's control, S6-003)")
    args = ap.parse_args(argv)
    from lwt.memory_run import unit_library
    paths = LwtPaths.from_env()
    # Memory conditions need their own frozen library, Q and R refuse one (FRZ-04); a changed one never starts (§4).
    lib = unit_library(paths, args.condition, args.block, args.library)
    logging.basicConfig(level=logging.INFO)
    diff_text = args.diff.read_text(errors="replace")
    ctx = prepare_run(paths, run_id=args.run_id, cve=args.cve, harness=args.harness, model=args.model,
                      condition=args.condition, stage=args.stage, corpus=args.corpus,
                      vuln_db=args.vuln_db, fixed_db=args.fixed_db, reasoning_effort=args.reasoning_effort)
    if lib:
        ctx.memory = plan_memory(ctx, lib, diff_text, block=args.block, replicate=args.replicate,
                                 public_only=args.public_reference)
    ctx.provenance = provenance(ctx, corpus=args.corpus, vuln_db=args.vuln_db, fixed_db=args.fixed_db, diff=args.diff)
    summary = run(ctx, diff_text=diff_text, max_iteration=args.max_iteration,
                  ledger=Ledger(paths.ledger), caps=Caps(max_tokens_per_run=ctx.limits.get("run_total_tokens")))
    print(json.dumps({k: summary[k] for k in ("run_id", "accepted", "accepted_iteration", "upstream_error")}))
    return 0


if __name__ == "__main__":
    stop_on_signals()   # SIGTERM/SIGINT: stop the run's windows and CodeQL jobs, then exit (review S5-008)
    sys.exit(main())
