"""Blind label check by Claude Opus 5.5 through lwt.harness (D-064), beside scripts/label_review.sh (Codex).

    python -m lwt.label_check CVE-2022-4244 [CVE ...]
    python -m lwt.label_check --programs MANIFEST     # the program digests scripts/label_review.sh records
    python -m lwt.label_check --codex-outcome RUN     # a scripts/label_review.sh session's outcome (exit code)

Each argument names a public manifest, $LWT_DATA_ROOT/data/challenges/<CVE>.public.jsonl: a CVE's challenges, or
another set of them such as CVE-2018-1002200.twins.

The workspace, $LWT_DATA_ROOT/runs/<run_id>/work, holds only what the Codex checker sees: the public manifest, its
`source` paths pointing at copies of the challenge trees inside the workspace. Labels, the generator and
private_evaluation/ stay outside. Claude Code runs restricted (lwt.harness): Read, Glob, Grep and Write, confined to
the workspace; no shell and no web. The prompt is the Codex checker's (prompts/review/labels_blind.md), then a note on
this session's tools and the answer schema (labels_blind_claude.md, labels_blind.schema.json).

The model writes answer.json in the workspace. Each run gets its own folder, private_evaluation/opus-5-5-blind/<CVE>/
<STAMP>/, made before the run starts: answer.json, copied only when the run was clean and the answer fits the schema
with one verdict per challenge, and then usage.json, its receipt (tokens, time, the served model, the digest of each
program it was shown (`programs`), any problem with the answer, and whether the answer was accepted).
scripts/label_agreement.py scores an answer only beside its own receipt, so a run stopped before its receipt counts as
missing, and a verdict only on the program it was given (review S6-PL-006). The full event stream stays in the run
folder under $LWT_DATA_ROOT.

Exit codes (the label chain reads them, lwt.stage6_labels; review S6-PL-003, round 4):
- 0 when every answer was accepted;
- 75 when a window did not end cleanly (a rate limit, the budget, a CLI failure, the clean-harness check) or the
  operator stopped the run, so the check can resume;
- 1 when an answer was not accepted (terminal).
scripts/label_review.sh, the Codex checker, exits with the same codes, from each session's outcome (`codex_outcome`).

The operator's stop (SIGTERM or SIGINT, `lwt.process.stop_on_signals`) stops the CLI's process group and waits for it,
and the window's usage is settled in the ledger as unresolved when no final token count came (review S6-PL-015). Its
run folder has no receipt, so it counts as missing.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import shutil
import sys
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

import jsonschema

from lwt.budget import Caps, Ledger
from lwt.config import REPO_ROOT, LwtPaths
from lwt.harness import AgentRequest, CliPin, load_cli_pins, run_agent
from lwt.process import STOP, Stopped, stop_on_signals
from lwt.schemas import ErrorKind
from lwt.provenance import tree_digest
from lwt.secretscan import scan

MODEL = "claude-opus-5-5"
OUT_NAME = "opus-5-5-blind"
TOOLS = ("Read", "Glob", "Grep", "Write")
RESUMABLE = 75                  # a window that did not end cleanly, or the operator's stop: the check can resume
RETRYABLE = {k.value for k in (ErrorKind.RATE_LIMITED, ErrorKind.BUDGET, ErrorKind.HARNESS,
                               ErrorKind.ISOLATION_VIOLATION)}
PROMPTS = REPO_ROOT / "prompts" / "review"
SCHEMA = PROMPTS / "labels_blind.schema.json"


def prompt() -> str:
    return ((PROMPTS / "labels_blind.md").read_text() + "\n" + (PROMPTS / "labels_blind_claude.md").read_text()
            + "```json\n" + SCHEMA.read_text().strip() + "\n```\n")


def prepare_workspace(manifest: Path, ws: Path) -> list[str]:
    """Copy the public manifest and the trees it names into WS, pointing `source` at the copies; return the ids."""
    rows = [json.loads(line) for line in manifest.read_text().splitlines() if line.strip()]
    for row in rows:
        copy = ws / "trees" / row["challenge_id"]
        shutil.copytree(row["source"], copy, symlinks=True)
        row["source"] = str(copy)
    (ws / "challenges.public.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    return [r["challenge_id"] for r in rows]


def programs(manifest: Path) -> dict[str, str | None]:
    """Challenge id -> the digest of the program a public MANIFEST row's `source` holds, as the generator records a
    variant's program (tree_digest, links recorded); None when the row names no tree that exists. A checker's receipt
    records them for the trees it was shown; scripts/label_agreement.py compares them with the current ones."""
    out = {}
    for line in manifest.read_text().splitlines():
        if line.strip():
            row = json.loads(line)
            src = Path(row["source"]) if row.get("source") else None
            out[row["challenge_id"]] = tree_digest(src, symlinks="record") if src and src.is_dir() else None
    return out


# -- a checker's runs, as scripts/label_agreement.py and the Stage 6 scorer read them ----------------------------

def runs_of(name: str, cve: str, root: Path) -> list[Path]:
    return sorted(p for p in (root / f"{name}-blind" / cve).glob("*") if p.is_dir())


def receipt(run: Path, read: list[Path] | None = None) -> tuple[bool, str]:
    """Whether RUN's own receipt shows success, and the outcome in words. An exclusion overrides the receipt. A
    scripts/label_review.sh run succeeds only if its outcome (outcome.json; for an older run, `codex_outcome` from its
    own records) is 0: an exit code of 0 alone is not enough (a web search, say, is a clean-harness violation). The
    files it reads are appended to READ (the evaluator's input manifest; review S6-LB-016)."""
    read = [] if read is None else read
    try:
        if (run / "excluded.json").is_file():          # e.g. a run whose sandbox was not blind (review D064-004)
            read.append(run / "excluded.json")
            return False, "excluded: " + json.loads((run / "excluded.json").read_text())["reason"]
        if (run / "usage.json").is_file():             # lwt.label_check
            read.append(run / "usage.json")
            r = json.loads((run / "usage.json").read_text())
            why = "; ".join(filter(None, [r["error_kind"], r["stopped_by"], *r["answer_problems"]]))
            return r["accepted"], "answer accepted" if r["accepted"] else why or "answer not accepted"
        if (run / "exit.json").is_file():              # scripts/label_review.sh: its outcome, not its exit code
            if not (run / "outcome.json").is_file():   # an older run: its outcome from its own records, no model call,
                read.append(run / "exit.json")         # its answer read as label_agreement reads it; written once
                codex_outcome(run, write_required=False)
            read.append(run / "outcome.json")
            outcome = json.loads((run / "outcome.json").read_text())
            return outcome["exit_code"] == 0, outcome["why"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as e:
        return False, f"unreadable receipt ({e!r})"
    return False, "no receipt"


BASIS = {"recorded": "recorded in the receipt", "copy": "recorded from the checker's copy (backfill)",
         "inferred": "inferred from the generation record (backfill)", "stale": "none: stale"}


def shown(run: Path, read: list[Path] | None = None) -> tuple[dict[str, str | None] | None, str, dict[str, str]]:
    """The program digests RUN was shown, their basis (BASIS) and why any is missing: its receipt's own, else its
    latest backfill record's (scripts/label_programs_backfill.py), else (None, "stale", {}). The files it reads are
    appended to READ (review S6-LB-016)."""
    read = [] if read is None else read
    for name in ("usage.json", "exit.json"):
        if (run / name).is_file():
            read.append(run / name)
            if (own := json_file(run / name).get("programs")) is not None:
                return own, "recorded", {}
            break
    if backfills := sorted(run.glob("programs_backfill_*.json")):
        read.append(backfills[-1])
        record = json_file(backfills[-1])
        return record["programs"], record["basis"], record.get("stale") or {}
    return None, "stale", {}


def json_file(path: Path) -> dict:
    return json.loads(path.read_text()) if path.is_file() else {}


def answer_problems(answer: Any, challenge_ids: Collection[str], *, write_required: bool = True) -> list[str]:
    """Why ANSWER is not one verdict per challenge in the schema's form; empty when it is. Without WRITE_REQUIRED, an
    answer from before the audit recorded the write it found is read as it was accepted, `write` left out (as
    scripts/label_agreement.py reads it)."""
    schema = json.loads(SCHEMA.read_text())
    if not write_required:
        item = schema["properties"]["challenges"]["items"]
        item["required"] = [k for k in item["required"] if k != "write"]
    problems = [f"schema: {e.message} at /{'/'.join(map(str, e.absolute_path))}"
                for e in jsonschema.Draft202012Validator(schema).iter_errors(answer)]
    if problems:
        return problems
    ids = [c["challenge_id"] for c in answer["challenges"]]
    for what, found in (("no verdict for", set(challenge_ids) - set(ids)),
                        ("unknown challenge", set(ids) - set(challenge_ids)),
                        ("more than one verdict for", {i for i in ids if ids.count(i) > 1})):
        problems += [f"{what} {i}" for i in sorted(found)]
    return problems


def codex_outcome(out: Path, *, write_required: bool = True) -> tuple[int, str]:
    """A scripts/label_review.sh session's outcome, from its run folder OUT, in this module's exit codes (review
    S6-PL-003, round 4), and why:
    - RESUMABLE when it did not end cleanly: no exit record (it was stopped), a web search (the clean-harness
      check), a rate limit or a CLI failure in its Codex events (lwt.harness.CodexStream, as the harness reads them),
      or a non-zero exit;
    - 1 when its answer was not accepted (the schema, one verdict per challenge of the manifest it was given);
    - 0 when it was.
    The outcome is also written beside the receipt, as outcome.json."""
    from lwt.harness import CodexStream
    exit_record, stream = json_file(out / "exit.json"), CodexStream()
    for line in (out / "events.jsonl").read_bytes().splitlines() if (out / "events.jsonl").is_file() else []:
        stream.feed(line)
    if not exit_record:
        code, why = RESUMABLE, "stopped: the session has no exit record"
    elif stream.violations:
        code, why = RESUMABLE, "the clean-harness check: " + "; ".join(stream.violations)
    elif stream.rate_limited():
        code, why = RESUMABLE, "rate limited"
    elif stream.errors or exit_record["exit_code"] != 0:
        code, why = RESUMABLE, f"CLI failure (exit {exit_record['exit_code']}, {len(stream.errors)} error events)"
    else:
        manifest = Path(json_file(out / "launch.json")["work"]) / "challenges.public.jsonl"
        ids = [json.loads(line)["challenge_id"] for line in manifest.read_text().splitlines() if line.strip()]
        _, problems = read_answer(out / "answer.json", ids, write_required=write_required)
        code, why = (1, "answer not accepted: " + "; ".join(problems)) if problems else (0, "answer accepted" + (
            "" if write_required else " (as read before the audit recorded writes)"))
    (out / "outcome.json").write_text(json.dumps({"exit_code": code, "why": why}) + "\n")
    return code, why


def read_answer(path: Path, challenge_ids: Collection[str], *, write_required: bool = True) -> tuple[Any, list[str]]:
    try:
        answer = json.loads(path.read_text())
    except FileNotFoundError:
        return None, [f"no {path.name} in the workspace"]
    except json.JSONDecodeError as e:
        return None, [f"{path.name} is not JSON: {e}"]
    return answer, answer_problems(answer, challenge_ids, write_required=write_required)


def _now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def check(paths: LwtPaths, cve: str, *, ledger: Ledger, pins: Mapping[str, CliPin] | None = None,
          timeout_s: float = 10800, max_turns: int = 300) -> dict:
    stamp = f"{datetime.datetime.now():%Y%m%d-%H%M%S}"
    run_id = f"label-check-{cve}-opus-5-5-{stamp}"
    # The run's folder comes first and its receipt last, so a run that stops in between (an operator stop, a crash)
    # is a latest run without a receipt, which scripts/label_agreement.py counts as missing (review D064-002).
    out = paths.private_evaluation / OUT_NAME / cve / stamp
    out.mkdir(parents=True)
    ws = paths.runs / run_id / "work"
    ws.mkdir(parents=True)
    ids = prepare_workspace(paths.data / "data" / "challenges" / f"{cve}.public.jsonl", ws)
    shown = programs(ws / "challenges.public.jsonl")             # the copies this session reads
    text = prompt()
    req = AgentRequest(harness="claude-code", model=MODEL, prompt=text, run_id=run_id, workspace=ws,
                       stage="label-check", role="label-check", task_id=cve, builtin_tools=TOOLS,
                       max_turns=max_turns, timeout_s=timeout_s, claude_effort="max")
    started = _now()
    r = run_agent(req, paths=paths, ledger=ledger, caps=Caps(max_invocations_per_run=1), pins=pins)
    answer, problems = read_answer(ws / "answer.json", ids)
    accepted = r.error_kind is None and not problems
    u = r.usage
    record = {
        "cve": cve, "model": MODEL, "effort": "max", "harness": "claude-code", "run_id": run_id,
        "invocation_id": r.invocation_id, "prompt_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "started": started, "finished": _now(), "duration_s": round(r.duration_s, 1),
        "models_seen": sorted(r.models_seen), "error_kind": r.error_kind and r.error_kind.value,
        "stopped_by": r.stopped_by, "violations": r.violations,
        "usage": u and {"input_tokens": u.input_tokens, "cache_read_tokens": u.cache_read_tokens,
                        "cache_write_tokens": u.cache_write_tokens, "output_tokens": u.output_tokens,
                        "reasoning_tokens": u.reasoning_tokens, "total_tokens": u.total_tokens},
        "programs": shown, "answer_problems": problems, "accepted": accepted,
        "events": str(r.events_path.relative_to(paths.data.resolve())),
    }
    if accepted:
        (out / "answer.json").write_text(json.dumps(answer, indent=2) + "\n")
    (out / "usage.json.tmp").write_text(json.dumps(record, indent=2) + "\n")
    (out / "usage.json.tmp").replace(out / "usage.json")        # the receipt appears whole, after the answer
    return record


def main(argv: list[str]) -> int:
    if argv[:1] == ["--programs"] and len(argv) == 2:
        print(json.dumps(programs(Path(argv[1]))))
        return 0
    if argv[:1] == ["--codex-outcome"] and len(argv) == 2:
        code, why = codex_outcome(Path(argv[1]))
        print(f"label review: {argv[1]}: {why} (exit {code})")
        return code
    if not argv or argv[0].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    paths = LwtPaths.from_env()
    ledger, pins = Ledger(paths.ledger), load_cli_pins(paths)
    failed = resumable = False
    for cve in argv:
        if STOP.is_set():                         # no new run after the operator's stop
            resumable = True
            break
        try:
            rec = check(paths, cve, ledger=ledger, pins=pins)
        except Stopped as e:                      # the CLI's group is gone, and its window settled
            print(json.dumps({"cve": cve, "stopped": str(e)}), flush=True)
            resumable = True
            break
        print(json.dumps({k: rec[k] for k in ("cve", "run_id", "accepted", "error_kind", "answer_problems",
                                               "duration_s")}), flush=True)
        failed |= not rec["accepted"] and rec["error_kind"] not in RETRYABLE
        resumable |= not rec["accepted"] and rec["error_kind"] in RETRYABLE
    hits = scan(sorted(p for p in (paths.private_evaluation / OUT_NAME).rglob("*") if p.is_file()))
    if hits:
        print(f"credential-shaped content in label check output: {hits}", file=sys.stderr)
        return 3
    return 1 if failed else RESUMABLE if resumable else 0


if __name__ == "__main__":
    stop_on_signals()   # SIGTERM/SIGINT: stop the CLI's process group and wait for it, then exit 75 (S6-PL-015)
    sys.exit(main(sys.argv[1:]))
