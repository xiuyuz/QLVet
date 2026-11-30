"""Which models do the subscription CLIs serve us? One tiny call per model.

    python scripts/model_probe.py OUT.json HARNESS:MODEL[:EFFORT] ...

Each call goes through lwt.harness exactly as experiments do (clean config,
confinement, ledger), with no tools and the prompt "Reply with exactly: OK".
A model counts as available when the call succeeds and the CLI reports the
requested model as the one that served it.
"""

from __future__ import annotations

import datetime
import json
import sys

from lwt.budget import Caps, Ledger
from lwt.config import LwtPaths
from lwt.harness import AgentRequest, load_cli_pins, run_agent


def probe(paths: LwtPaths, harness: str, model: str, effort: str) -> dict:
    run_id = f"model-probe-{model}-{datetime.datetime.now():%Y%m%d-%H%M%S}"
    ws = paths.runs / run_id / "work"
    ws.mkdir(parents=True)
    req = AgentRequest(harness=harness, model=model, prompt="Reply with exactly: OK", run_id=run_id, workspace=ws,
                       stage="model-probe", role="probe", max_turns=2, timeout_s=300, reasoning_effort=effort)
    r = run_agent(req, paths=paths, ledger=Ledger(paths.ledger), caps=Caps(max_invocations_per_run=1),
                  pins=load_cli_pins(paths))
    return {"harness": harness, "model": model, "effort": effort if harness == "codex" else None, "run_id": run_id,
            "error_kind": r.error_kind and r.error_kind.value, "models_seen": sorted(r.models_seen),
            "final_text": (r.final_text or "")[:200], "tokens": r.usage.total_tokens if r.usage else None,
            "available": r.error_kind is None and model in r.models_seen}


def main() -> int:
    out, specs = sys.argv[1], sys.argv[2:]
    paths = LwtPaths.from_env()
    rows = []
    for spec in specs:
        harness, model, *rest = spec.split(":")
        row = probe(paths, harness, model, rest[0] if rest else "medium")
        row["date"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        rows.append(row)
        print(json.dumps(row), flush=True)
    with open(out, "w") as f:
        json.dump(rows, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
