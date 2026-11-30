"""Markdown table of recorded model calls, generated from the ledger (AGENTS.md rule 9).

    python scripts/usage_table.py [--until 2026-11-22T10:31:00]

`rows` is also what `python -m lwt.evaluate` writes to reports/usage.csv. `--until` (UTC, as the ledger records
times) shows the ledger as it stood then.
"""

from __future__ import annotations

import sqlite3
import sys

from lwt.config import LwtPaths

TOKENS = ("input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens", "reasoning_tokens")


def connect(path) -> sqlite3.Connection:
    """The ledger, read-only."""
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def rows(db: sqlite3.Connection, until: str | None = None) -> list[dict]:
    """Calls per stage, CLI, model and channel, in order of first call: how many, how many settled, unresolved or still
    reserved, and the settled tokens by category. "tokens" adds input, cache reads, cache writes and output; reasoning
    tokens are part of the output. With UNTIL (an ISO time in UTC), the ledger as it stood then: the calls started by
    UNTIL, each counting as settled or unresolved only if it ended by UNTIL."""
    done = "ended_at IS NOT NULL AND ended_at <= :at"
    sums = ", ".join(f"SUM(CASE WHEN status = 'settled' AND {done} THEN COALESCE({t}, 0) ELSE 0 END)" for t in TOKENS)
    out = []
    for r in db.execute(f"""
        SELECT stage, harness, requested_model, billing_channel, COUNT(*), SUM(status = 'settled' AND {done}),
               SUM(status = 'unresolved' AND {done}), {sums}
        FROM invocations WHERE started_at <= :at
        GROUP BY stage, harness, requested_model, billing_channel ORDER BY MIN(started_at)""", {"at": until or "9999"}):
        stage, cli, model, channel, calls, settled, unresolved, *tokens = r
        row = {"stage": stage, "cli": cli, "model": model, "channel": channel, "calls": calls, "settled": settled,
               "unresolved": unresolved, "reserved": calls - settled - unresolved, **dict(zip(TOKENS, tokens))}
        row["tokens"] = sum(row[t] for t in TOKENS[:4])
        out.append(row)
    return out


def markdown(table: list[dict]) -> list[str]:
    return ["| Stage | CLI | Model | Calls | Settled | Unresolved | Tokens (settled) | Channel |",
            "|---|---|---|---|---|---|---|---|",
            *(f"| {r['stage']} | {r['cli']} | {r['model']} | {r['calls']} | {r['settled']} | {r['unresolved']} | "
              f"{r['tokens']:,} | {r['channel']} |" for r in table)]


def main(argv: list[str]) -> int:
    until = argv[argv.index("--until") + 1] if "--until" in argv else None
    print("\n".join(markdown(rows(connect(LwtPaths.from_env().ledger), until))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
