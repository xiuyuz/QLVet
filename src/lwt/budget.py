"""Transactional usage ledger (handoff §6, amended by D-001/D-003/D-012).

Every model-backed CLI invocation gets a row before it starts and is settled
afterwards. Money is integer micro-USD. Rules:

- API channel: requires an explicit authorization and a verified rate card;
  a conservative reservation is checked atomically against every cap
  (``BEGIN IMMEDIATE`` serializes concurrent writers).
- Subscription channel: no dollars are reserved, but per-run invocation and
  token caps are checked before every start, and an *estimated*
  API-equivalent cost is recorded when a verified rate card exists.
- Missing usage never settles to zero: the row becomes ``unresolved`` and
  keeps its reservation until reconciled.
- Retries are linked to the attempt they retry and count against the same caps.
- Unknown rates give an unknown (NULL) estimate, never zero.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from lwt.schemas import BillingChannel

MTOK = 1_000_000


class BudgetError(RuntimeError):
    """A cap or authorization check failed. This is a status, not a result."""


@dataclass(frozen=True)
class Usage:
    """Normalized token usage for one invocation.

    ``input_tokens`` excludes cache reads and cache writes;
    ``reasoning_tokens`` is a subset of ``output_tokens`` and is never added
    again. Normalizers per provider live next to the CLI parsers.
    """
    input_tokens: int
    cache_read_tokens: int
    cache_write_tokens: int
    output_tokens: int
    reasoning_tokens: int = 0
    raw: Mapping[str, Any] | None = None

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.cache_read_tokens + self.cache_write_tokens + self.output_tokens

    def __post_init__(self) -> None:
        for name in ("input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens", "reasoning_tokens"):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must be non-negative")
        if self.reasoning_tokens > self.output_tokens:
            raise ValueError("reasoning_tokens must be a subset of output_tokens")


@dataclass(frozen=True)
class RateCard:
    """Per-million-token prices in micro-USD; None means 'not known'."""
    rate_card_id: str
    provider: str
    model: str
    input_micro_per_mtok: int | None
    cache_read_micro_per_mtok: int | None
    cache_write_micro_per_mtok: int | None
    output_micro_per_mtok: int | None
    source: str
    verified_on: str


def _ceil_div(a: int, b: int) -> int:
    return -(-a // b)


def estimate_micro_usd(usage: Usage, card: RateCard | None) -> int | None:
    """Conservative (rounded-up) API-equivalent estimate, or None if unknown."""
    if card is None:
        return None
    parts = [
        (usage.input_tokens, card.input_micro_per_mtok),
        (usage.cache_read_tokens, card.cache_read_micro_per_mtok),
        (usage.cache_write_tokens, card.cache_write_micro_per_mtok),
        (usage.output_tokens, card.output_micro_per_mtok),
    ]
    total = 0
    for tokens, rate in parts:
        if tokens == 0:
            continue
        if rate is None:
            return None
        total += tokens * rate
    return _ceil_div(total, MTOK)


@dataclass(frozen=True)
class Caps:
    max_invocations_per_run: int | None = None
    max_tokens_per_run: int | None = None
    max_attempts: int = 3                      # 1 + max_transient_retries
    # Dollar caps apply to committed micro-USD of the given channel.
    run_cap_micro_usd: int | None = None
    stage_cap_micro_usd: int | None = None     # cumulative over all runs of the stage
    global_cap_micro_usd: int | None = None    # cumulative over everything in the channel


_SCHEMA = """
CREATE TABLE IF NOT EXISTS rate_cards(
  rate_card_id TEXT PRIMARY KEY,
  provider TEXT NOT NULL, model TEXT NOT NULL,
  input_micro_per_mtok INTEGER, cache_read_micro_per_mtok INTEGER,
  cache_write_micro_per_mtok INTEGER, output_micro_per_mtok INTEGER,
  source TEXT NOT NULL, verified_on TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS invocations(
  invocation_id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL, task_id TEXT, condition TEXT, stage TEXT NOT NULL,
  provider TEXT NOT NULL, harness TEXT NOT NULL, harness_version TEXT NOT NULL,
  billing_channel TEXT NOT NULL CHECK (billing_channel IN ('subscription','api')),
  role TEXT NOT NULL, requested_model TEXT NOT NULL, returned_model TEXT,
  attempt INTEGER NOT NULL, retry_of TEXT REFERENCES invocations(invocation_id),
  status TEXT NOT NULL CHECK (status IN ('reserved','settled','unresolved')),
  reserved_micro_usd INTEGER NOT NULL,
  input_tokens INTEGER, cache_read_tokens INTEGER, cache_write_tokens INTEGER,
  output_tokens INTEGER, reasoning_tokens INTEGER, raw_usage TEXT,
  rate_card_id TEXT REFERENCES rate_cards(rate_card_id),
  estimated_micro_usd INTEGER, billed_micro_usd INTEGER,
  started_at TEXT NOT NULL, ended_at TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS inv_run ON invocations(run_id);
CREATE INDEX IF NOT EXISTS inv_stage ON invocations(stage, billing_channel);
CREATE TABLE IF NOT EXISTS allocations(
  allocation_id TEXT PRIMARY KEY, billing_channel TEXT NOT NULL,
  description TEXT NOT NULL, micro_usd INTEGER NOT NULL, recorded_at TEXT NOT NULL);
"""

# Committed spend: open reservations plus settled costs. A settled row with an
# unknown estimate keeps counting its reservation (conservative).
_COMMITTED_SQL = """
SELECT COALESCE(SUM(CASE
  WHEN status IN ('reserved','unresolved') THEN reserved_micro_usd
  ELSE COALESCE(billed_micro_usd, estimated_micro_usd, reserved_micro_usd) END), 0)
FROM invocations WHERE billing_channel = ?
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Ledger:
    def __init__(self, path: Path, *, read_only: bool = False) -> None:
        self.path = Path(path)
        if read_only:                       # reports read the ledger and never write it (lwt.evaluate)
            self._db = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, check_same_thread=False)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Invocations are sequential, but the QLCoder adapter runs them in a worker thread.
        self._db = sqlite3.connect(self.path, isolation_level=None, timeout=60, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    # -- rate cards ---------------------------------------------------------
    def add_rate_card(self, card: RateCard) -> None:
        self._db.execute(
            "INSERT INTO rate_cards VALUES (?,?,?,?,?,?,?,?,?)",
            (card.rate_card_id, card.provider, card.model, card.input_micro_per_mtok,
             card.cache_read_micro_per_mtok, card.cache_write_micro_per_mtok,
             card.output_micro_per_mtok, card.source, card.verified_on))

    def rate_card(self, rate_card_id: str | None) -> RateCard | None:
        if rate_card_id is None:
            return None
        row = self._db.execute("SELECT * FROM rate_cards WHERE rate_card_id=?", (rate_card_id,)).fetchone()
        return RateCard(*row) if row else None

    # -- queries -------------------------------------------------------------
    def committed_micro_usd(self, channel: BillingChannel, *, stage: str | None = None,
                            run_id: str | None = None) -> int:
        sql, args = _COMMITTED_SQL, [channel.value]
        if stage is not None:
            sql += " AND stage = ?"
            args.append(stage)
        if run_id is not None:
            sql += " AND run_id = ?"
            args.append(run_id)
        committed = self._db.execute(sql, args).fetchone()[0]
        if stage is None and run_id is None:
            committed += self._db.execute(
                "SELECT COALESCE(SUM(micro_usd),0) FROM allocations WHERE billing_channel=?",
                (channel.value,)).fetchone()[0]
        return committed

    def run_tokens(self, run_id: str) -> int:
        return self._db.execute(
            "SELECT COALESCE(SUM(COALESCE(input_tokens,0)+COALESCE(cache_read_tokens,0)"
            "+COALESCE(cache_write_tokens,0)+COALESCE(output_tokens,0)),0) "
            "FROM invocations WHERE run_id=?", (run_id,)).fetchone()[0]

    def run_invocations(self, run_id: str) -> int:
        return self._db.execute("SELECT COUNT(*) FROM invocations WHERE run_id=?", (run_id,)).fetchone()[0]

    def run_invocation_ids(self, run_id: str) -> list[str]:
        """RUN_ID's invocations, in the order they began."""
        return [r[0] for r in self._db.execute("SELECT invocation_id FROM invocations WHERE run_id=? ORDER BY rowid",
                                               (run_id,))]

    def run_usage(self, run_id: str, *, role: str | None = None) -> dict[str, Any]:
        """RUN_ID's usage for cost reports (handoff §15; D-012), or that of its invocations in ROLE only: tokens by
        category over its settled invocations, and the invocations whose usage is not known (unresolved, or never
        settled) listed, never counted as zero. Reasoning tokens are part of the output tokens, so the total leaves
        them out."""
        rows = self._db.execute(
            "SELECT invocation_id, status, input_tokens, cache_read_tokens, cache_write_tokens, output_tokens,"
            " reasoning_tokens FROM invocations WHERE run_id=? AND (? IS NULL OR role=?) ORDER BY rowid",
            (run_id, role, role)).fetchall()
        settled = [r for r in rows if r[1] == "settled"]
        categories = ("input", "cache_read", "cache_write", "output", "reasoning")
        tokens = {k: sum(r[i] for r in settled) for i, k in enumerate(categories, 2)}
        tokens["total"] = sum(tokens[k] for k in categories[:4])
        return {"invocations": len(rows), "settled": len(settled), "tokens": tokens,
                "unresolved": [r[0] for r in rows if r[1] != "settled"]}

    def row(self, invocation_id: str) -> dict[str, Any]:
        cur = self._db.execute("SELECT * FROM invocations WHERE invocation_id=?", (invocation_id,))
        cols = [d[0] for d in cur.description]
        values = cur.fetchone()
        if values is None:
            raise KeyError(invocation_id)
        return dict(zip(cols, values))

    def record_allocation(self, channel: BillingChannel, description: str, micro_usd: int) -> None:
        """Spending outside our requests (e.g. a coding agent on the same API key)."""
        self._db.execute("INSERT INTO allocations VALUES (?,?,?,?,?)",
                         (uuid.uuid4().hex, channel.value, description, micro_usd, _now()))

    # -- lifecycle ------------------------------------------------------------
    def begin(self, *, run_id: str, stage: str, provider: str, harness: str, harness_version: str,
              channel: BillingChannel, role: str, requested_model: str, caps: Caps,
              reserve_micro_usd: int = 0, rate_card_id: str | None = None,
              retry_of: str | None = None, task_id: str | None = None,
              condition: str | None = None, api_authorized: bool = False) -> str:
        if channel is BillingChannel.API:
            if not api_authorized:
                raise BudgetError("API channel is not authorized (billing.api.live_enabled is false)")
            if self.rate_card(rate_card_id) is None:
                raise BudgetError("API channel requires a verified rate card")
            if reserve_micro_usd <= 0:
                raise BudgetError("API channel requires a positive conservative reservation")
        elif reserve_micro_usd:
            raise BudgetError("subscription channel does not reserve dollars")
        invocation_id = uuid.uuid4().hex
        cur = self._db
        cur.execute("BEGIN IMMEDIATE")
        try:
            attempt = 1
            if retry_of is not None:
                prev = cur.execute("SELECT run_id, attempt FROM invocations WHERE invocation_id=?",
                                   (retry_of,)).fetchone()
                if prev is None or prev[0] != run_id:
                    raise BudgetError("retry_of must reference an earlier attempt of the same run")
                attempt = prev[1] + 1
                if attempt > caps.max_attempts:
                    raise BudgetError(f"attempt {attempt} exceeds max_attempts={caps.max_attempts}")
            if caps.max_invocations_per_run is not None:
                n = cur.execute("SELECT COUNT(*) FROM invocations WHERE run_id=?", (run_id,)).fetchone()[0]
                if n >= caps.max_invocations_per_run:
                    raise BudgetError(f"run {run_id} reached max_invocations_per_run={caps.max_invocations_per_run}")
            if caps.max_tokens_per_run is not None:
                if self.run_tokens(run_id) >= caps.max_tokens_per_run:
                    raise BudgetError(f"run {run_id} reached max_tokens_per_run={caps.max_tokens_per_run}")
                unresolved = cur.execute(
                    "SELECT COUNT(*) FROM invocations WHERE run_id=? AND status='unresolved'",
                    (run_id,)).fetchone()[0]
                if unresolved:
                    raise BudgetError(f"run {run_id} has unresolved usage; token cap cannot be checked")
            checks = [
                (caps.run_cap_micro_usd, self.committed_micro_usd(channel, run_id=run_id), "run"),
                (caps.stage_cap_micro_usd, self.committed_micro_usd(channel, stage=stage), "stage"),
                (caps.global_cap_micro_usd, self.committed_micro_usd(channel), "global"),
            ]
            for cap, committed, scope in checks:
                if cap is not None and committed + reserve_micro_usd > cap:
                    raise BudgetError(f"{scope} cap {cap} µUSD would be exceeded "
                                      f"(committed {committed} + reserve {reserve_micro_usd})")
            cur.execute(
                "INSERT INTO invocations (invocation_id, run_id, task_id, condition, stage, provider,"
                " harness, harness_version, billing_channel, role, requested_model, attempt, retry_of,"
                " status, reserved_micro_usd, rate_card_id, started_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?, 'reserved', ?,?,?)",
                (invocation_id, run_id, task_id, condition, stage, provider, harness, harness_version,
                 channel.value, role, requested_model, attempt, retry_of, reserve_micro_usd,
                 rate_card_id, _now()))
            cur.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:     # SQLite rolls back itself on some errors (SQLITE_FULL): a second ROLLBACK
                cur.execute("ROLLBACK")     # would replace the original error (review S6-LB-020, round 9)
            raise
        return invocation_id

    def settle(self, invocation_id: str, usage: Usage | None, *, returned_model: str | None,
               rate_card_id: str | None = None, billed_micro_usd: int | None = None,
               note: str | None = None) -> None:
        """Record usage. ``usage=None`` (missing/ambiguous) leaves the row unresolved."""
        row = self.row(invocation_id)
        if row["status"] != "reserved":
            raise BudgetError(f"invocation {invocation_id} is already {row['status']}")
        if usage is None:
            self._db.execute(
                "UPDATE invocations SET status='unresolved', returned_model=?, ended_at=?, note=? "
                "WHERE invocation_id=?", (returned_model, _now(), note or "usage missing", invocation_id))
            return
        card_id = rate_card_id if rate_card_id is not None else row["rate_card_id"]
        estimate = estimate_micro_usd(usage, self.rate_card(card_id))
        self._db.execute(
            "UPDATE invocations SET status='settled', returned_model=?, input_tokens=?,"
            " cache_read_tokens=?, cache_write_tokens=?, output_tokens=?, reasoning_tokens=?,"
            " raw_usage=?, rate_card_id=?, estimated_micro_usd=?, billed_micro_usd=?, ended_at=?, note=?"
            " WHERE invocation_id=?",
            (returned_model, usage.input_tokens, usage.cache_read_tokens, usage.cache_write_tokens,
             usage.output_tokens, usage.reasoning_tokens,
             json.dumps(usage.raw, sort_keys=True) if usage.raw is not None else None,
             card_id, estimate, billed_micro_usd, _now(), note, invocation_id))

    def resolve(self, invocation_id: str, usage: Usage, *, returned_model: str | None = None,
                billed_micro_usd: int | None = None, note: str = "reconciled") -> None:
        """Reconcile an unresolved row once usage becomes known."""
        row = self.row(invocation_id)
        if row["status"] != "unresolved":
            raise BudgetError(f"invocation {invocation_id} is {row['status']}, not unresolved")
        self._db.execute("UPDATE invocations SET status='reserved' WHERE invocation_id=?", (invocation_id,))
        self.settle(invocation_id, usage, returned_model=returned_model or row["returned_model"],
                    billed_micro_usd=billed_micro_usd, note=note)
