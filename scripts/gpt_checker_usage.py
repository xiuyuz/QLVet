"""Label-free usage of the GPT blind label checks, gpt-6-astra and gpt-6.2-astra (stage gate S6-006, D-084).

The checks run Codex through `scripts/label_review.sh`, outside the ledger. This writes one row per checker session:
the registry, the label set, the session, the requested model (from its launch receipt), the token counts Codex
reports in the session's `turn.completed` events, the exit code and whether usage was recorded. It reads only
those fields, never an answer, a label or a program.

    python scripts/gpt_checker_usage.py --out reports/stage6/gpt_checker_usage.csv REGISTRY [REGISTRY ...]

A REGISTRY is a checkout's `private_evaluation/`. A session found in several registries (a tracked file seen from
two checkouts) is counted once, under the first registry that holds it.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

FIELDS = ("registry", "label_set", "session", "model", "input_tokens", "cached_input_tokens", "output_tokens",
          "total_tokens", "turns", "exit_code", "usage")


def sessions(registry: Path):
    """(label set, session, events file, exit file, launch receipt) for both layouts:
    `gpt-6.2-astra-blind/<set>/<time>/` and the earlier `astra-blind/<set>.events.jsonl`."""
    for ev in sorted(registry.glob("gpt-6.2-astra-blind/*/*/events.jsonl")):
        yield ev.parent.parent.name, ev.parent.name, ev, ev.parent / "exit.json", ev.parent / "launch.json"
    for ev in sorted(registry.glob("astra-blind/*.events.jsonl")):
        name = ev.name[: -len(".events.jsonl")]
        yield name, "astra-blind", ev, None, ev.parent / f"{name}.launch.json"


def usage(events: Path) -> dict:
    totals = {"input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0, "turns": 0}
    for line in events.read_text(errors="replace").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("type") == "turn.completed" and isinstance(e.get("usage"), dict):
            u = e["usage"]
            totals["turns"] += 1
            for k in ("input_tokens", "cached_input_tokens", "output_tokens"):
                totals[k] += int(u.get(k) or 0)
    return totals


def rows(registries: list[Path]) -> list[dict]:
    seen, out = set(), []
    for reg in registries:
        for label_set, session, ev, exit_file, launch_file in sessions(reg):
            key = (label_set, session)
            if key in seen:
                continue
            seen.add(key)
            u = usage(ev)
            exit_code = None
            if exit_file is not None and exit_file.is_file():
                exit_code = json.loads(exit_file.read_text()).get("exit_code")
            model = json.loads(launch_file.read_text()).get("model") if launch_file.is_file() else None
            out.append({"registry": str(reg), "label_set": label_set, "session": session, "model": model, **u,
                        "total_tokens": u["input_tokens"] + u["output_tokens"], "exit_code": exit_code,
                        "usage": "recorded" if u["turns"] else "unresolved"})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("registries", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    rs = rows(a.registries)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rs)
    total = sum(r["total_tokens"] for r in rs)
    unresolved = [f"{r['label_set']}/{r['session']}" for r in rs if r["usage"] == "unresolved"]
    print(f"{len(rs)} sessions, {total:,} tokens (input, cached input included, plus output); "
          f"usage unresolved: {unresolved or 'none'}")
    for m in sorted({r["model"] or "unknown" for r in rs}):
        ms = [r for r in rs if (r["model"] or "unknown") == m]
        print(f"  {m}: {len(ms)} sessions, {sum(r['total_tokens'] for r in ms):,} tokens")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
