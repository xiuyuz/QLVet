"""Ledger: caps, atomic reservations, missing usage, retries (handoff §6, §17)."""

from __future__ import annotations

import multiprocessing as mp
from pathlib import Path

import pytest

from lwt.budget import BudgetError, Caps, Ledger, RateCard, Usage, estimate_micro_usd
from lwt.schemas import BillingChannel

CARD = RateCard("test-card", "openai", "m", input_micro_per_mtok=1_000_000, cache_read_micro_per_mtok=100_000,
                cache_write_micro_per_mtok=None, output_micro_per_mtok=4_000_000,
                source="unit test", verified_on="2026-11-11")


def _begin(ledger: Ledger, **kw) -> str:
    base = dict(run_id="r1", stage="A", provider="anthropic", harness="claude-code", harness_version="2.1.322",
                channel=BillingChannel.SUBSCRIPTION, role="experiment", requested_model="m", caps=Caps())
    base.update(kw)
    return ledger.begin(**base)


def test_estimate_is_unknown_without_rate_card_or_needed_rate():
    u = Usage(10, 0, 5, 1)
    assert estimate_micro_usd(u, None) is None
    assert estimate_micro_usd(u, CARD) is None          # cache_write rate unknown
    assert estimate_micro_usd(Usage(10, 0, 0, 1), CARD) == 14  # ceil((10*1e6 + 1*4e6)/1e6)


def test_reasoning_tokens_are_a_subset_never_added():
    u = Usage(100, 0, 0, 50, reasoning_tokens=40)
    assert u.total_tokens == 150
    with pytest.raises(ValueError):
        Usage(100, 0, 0, 10, reasoning_tokens=20)


def test_api_channel_requires_authorization_rate_card_and_reservation(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    ledger.add_rate_card(CARD)
    api = dict(channel=BillingChannel.API, provider="openai", rate_card_id="test-card")
    with pytest.raises(BudgetError, match="not authorized"):
        _begin(ledger, **api, reserve_micro_usd=10)
    with pytest.raises(BudgetError, match="rate card"):
        _begin(ledger, channel=BillingChannel.API, api_authorized=True, reserve_micro_usd=10, rate_card_id=None)
    with pytest.raises(BudgetError, match="reservation"):
        _begin(ledger, **api, api_authorized=True)
    _begin(ledger, **api, api_authorized=True, reserve_micro_usd=10)


def test_subscription_channel_reserves_no_dollars(tmp_path):
    with pytest.raises(BudgetError):
        _begin(Ledger(tmp_path / "l.db"), reserve_micro_usd=5)


def test_missing_usage_stays_unresolved_and_keeps_reservation(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    ledger.add_rate_card(CARD)
    inv = _begin(ledger, channel=BillingChannel.API, provider="openai", rate_card_id="test-card",
                 api_authorized=True, reserve_micro_usd=500)
    ledger.settle(inv, None, returned_model=None)
    row = ledger.row(inv)
    assert row["status"] == "unresolved" and row["estimated_micro_usd"] is None
    assert ledger.committed_micro_usd(BillingChannel.API) == 500   # not zero
    ledger.resolve(inv, Usage(100, 0, 0, 10), returned_model="m")
    assert ledger.row(inv)["status"] == "settled"
    assert ledger.committed_micro_usd(BillingChannel.API) == 140


def test_unresolved_usage_blocks_token_cap_checks(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    caps = Caps(max_tokens_per_run=1_000)
    inv = _begin(ledger, caps=caps)
    ledger.settle(inv, None, returned_model=None)       # e.g. ambiguous timeout
    with pytest.raises(BudgetError, match="unresolved"):
        _begin(ledger, caps=caps)


def test_run_caps_on_invocations_and_tokens(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    caps = Caps(max_invocations_per_run=2, max_tokens_per_run=1_000)
    inv = _begin(ledger, caps=caps)
    ledger.settle(inv, Usage(900, 0, 0, 200), returned_model="m")
    with pytest.raises(BudgetError, match="max_tokens_per_run"):
        _begin(ledger, caps=caps)
    other = _begin(ledger, caps=Caps(max_invocations_per_run=2), run_id="r2")
    ledger.settle(other, Usage(1, 0, 0, 1), returned_model="m")
    _begin(ledger, caps=Caps(max_invocations_per_run=2), run_id="r2")
    with pytest.raises(BudgetError, match="max_invocations_per_run"):
        _begin(ledger, caps=Caps(max_invocations_per_run=2), run_id="r2")


def test_retries_are_linked_counted_and_bounded(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    caps = Caps(max_attempts=3)
    first = _begin(ledger, caps=caps)
    second = _begin(ledger, caps=caps, retry_of=first)
    third = _begin(ledger, caps=caps, retry_of=second)
    assert [ledger.row(i)["attempt"] for i in (first, second, third)] == [1, 2, 3]
    with pytest.raises(BudgetError, match="max_attempts"):
        _begin(ledger, caps=caps, retry_of=third)
    with pytest.raises(BudgetError, match="same run"):
        _begin(ledger, caps=caps, retry_of=first, run_id="other")


def test_settled_row_cannot_be_settled_again(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    inv = _begin(ledger)
    ledger.settle(inv, Usage(1, 0, 0, 1), returned_model="m")
    with pytest.raises(BudgetError):
        ledger.settle(inv, Usage(1, 0, 0, 1), returned_model="m")


def test_construction_cost_from_the_ledger_never_counts_unresolved_as_zero(tmp_path):   # COST-05; STAGE5_DESIGN §9
    ledger = Ledger(tmp_path / "l.db")
    settled = _begin(ledger, run_id="x-1")
    ledger.settle(settled, Usage(100, 2_000, 30, 50, reasoning_tokens=20), returned_model="m")
    missing = _begin(ledger, run_id="x-1")
    ledger.settle(missing, None, returned_model=None)        # usage missing: unresolved
    never = _begin(ledger, run_id="x-1")                     # never settled (its process died)
    _begin(ledger, run_id="another-run")
    usage = ledger.run_usage("x-1")
    assert usage["tokens"] == {"input": 100, "cache_read": 2_000, "cache_write": 30, "output": 50, "reasoning": 20,
                               "total": 2_180}             # settled rows only; reasoning is part of the output
    assert (usage["invocations"], usage["settled"], usage["unresolved"]) == (3, 1, [missing, never])
    assert ledger.run_usage("no-run") == {"invocations": 0, "settled": 0, "unresolved": [],
                                          "tokens": dict.fromkeys(usage["tokens"], 0)}


def _reserve_worker(args) -> bool:
    path, n = args
    ledger = Ledger(Path(path))
    try:
        ledger.begin(run_id=f"r{n}", stage="D", provider="openai", harness="codex", harness_version="0.167.0",
                     channel=BillingChannel.API, role="experiment", requested_model="m",
                     caps=Caps(stage_cap_micro_usd=1_000), reserve_micro_usd=300,
                     rate_card_id="test-card", api_authorized=True)
        return True
    except BudgetError:
        return False
    finally:
        ledger.close()


def test_concurrent_reservations_never_exceed_the_stage_cap(tmp_path):
    path = tmp_path / "l.db"
    ledger = Ledger(path)
    ledger.add_rate_card(CARD)
    ledger.close()
    with mp.get_context("spawn").Pool(8) as pool:
        ok = pool.map(_reserve_worker, [(str(path), i) for i in range(16)])
    assert sum(ok) == 3                     # 3 * 300 <= 1000 < 4 * 300
    assert Ledger(path).committed_micro_usd(BillingChannel.API, stage="D") == 900


def test_external_allocations_count_toward_the_global_cap(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    ledger.add_rate_card(CARD)
    ledger.record_allocation(BillingChannel.API, "coding agent on the same key", 900)
    with pytest.raises(BudgetError, match="global"):
        _begin(ledger, channel=BillingChannel.API, provider="openai", rate_card_id="test-card",
               api_authorized=True, reserve_micro_usd=200, caps=Caps(global_cap_micro_usd=1_000))


def test_a_full_ledger_raises_its_own_error_from_a_reservation(tmp_path):    # label builder review S6-LB-020, round 9
    """SQLite rolls back by itself on SQLITE_FULL; a second ROLLBACK had replaced the storage error with SQLITE_ERROR
    ("no transaction is active"), which the label builder took for a bug and exited 1 on."""
    import sqlite3
    ledger = Ledger(tmp_path / "l.db")
    ledger._db.execute("PRAGMA max_page_count = " + str(ledger._db.execute("PRAGMA page_count").fetchone()[0]))
    with pytest.raises(sqlite3.OperationalError) as full:
        for n in range(10_000):
            _begin(ledger, run_id=f"r{n}")
    assert full.value.sqlite_errorcode == sqlite3.SQLITE_FULL and not ledger._db.in_transaction
