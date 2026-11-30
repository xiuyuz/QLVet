"""Tests of make_tables.py (standard library only; no model, CodeQL or held-out data).

    python3 -I -B report/tables/test_make_tables.py -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("make_tables", HERE / "make_tables.py")
mt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mt)


def counts(complete: int, total: int, unknown: int = 0) -> dict:
    return {"complete": complete, "unknown": unknown, "total": total}


def draw(status="scored", pair_counts=None, **items) -> dict:
    return {"status": status, "items": {"1": None, "2": None, "3": None}, "repairs": [], "silenced": {},
            "offer": None, "note": None, "pair_counts": pair_counts if pair_counts is not None else {}, **items}


def target(name, cve, draws, level="method", unavailable=None) -> dict:
    return {"target": name, "cve": cve, "level": level, "unavailable": unavailable, "pairs": ["a/b"],
            "pair_families": {"a/b": {"family": "T07F", "edit": "the check tests another value"}},
            "draws": {str(k): v for k, v in draws.items()}}


def tmpdir(case: unittest.TestCase) -> Path:
    d = tempfile.TemporaryDirectory()
    case.addCleanup(d.cleanup)
    return Path(d.name)


def ledger(rows, path: str = ":memory:") -> sqlite3.Connection:
    """A fixture ledger: ROWS of (run id, task id, condition, stage, tokens[, status]), ten minutes each; the status is
    "settled" unless given ("unresolved", "reserved")."""
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE invocations(invocation_id TEXT, run_id TEXT, task_id TEXT, condition TEXT,
                  stage TEXT, harness TEXT, requested_model TEXT, billing_channel TEXT, status TEXT,
                  input_tokens INTEGER, cache_read_tokens INTEGER, cache_write_tokens INTEGER, output_tokens INTEGER,
                  started_at TEXT, ended_at TEXT)""")
    for i, (run, task, cond, stage, tokens, *status) in enumerate(rows):
        db.execute("INSERT INTO invocations VALUES (?,?,?,?,?,'claude-code','m','subscription',?,?,0,0,0,"
                   "'2026-11-25T05:00:00+00:00','2026-11-25T05:10:00+00:00')",
                   (str(i), run, task, cond, stage, (status or ["settled"])[0], tokens))
    db.commit()
    return db


CVE = "CVE-2018-1002202"                    # a development subject (zip4j); no held-out data is used
# The pre-launch review's stand-in (S6-PL-008): each fit costs 1,000 tokens and each draw's scratch 100.
FIXTURE_LEDGER = [("l-fit1-1", "x", "S6", "stage6-library", 1000),          # construction, fit 1
                  ("l-fit2-1", "x", "S6", "stage6-library", 1000),          # construction, fit 2
                  ("t-1", CVE, "Q", "stage6-target", 500),                  # the QLCoder draws (shared)
                  ("t-2", CVE, "Q", "stage6-target", 500),
                  (f"s-{CVE}-1", CVE, "S6", "stage6-scratch", 100),         # scratch, draw 1
                  (f"s-{CVE}-2", CVE, "S6", "stage6-scratch", 100)]         # scratch, draw 2
FIXTURE_RUNS = {(CVE, 1): {"synthesis": "t-1", f"scratch:s-{CVE}-1": f"s-{CVE}-1"},
                (CVE, 2): {"synthesis": "t-2", f"scratch:s-{CVE}-2": f"s-{CVE}-2"}}


def frozen_schedule(root: Path, runs: dict, cut: list | None = None) -> Path:
    """A frozen schedule folder as lwt.stage6_target writes it: each draw's manifest.json with its "runs", and
    freeze.json with each manifest's SHA-256 (and CUT)."""
    draws = {}
    for (target_id, k), r in runs.items():
        folder = root / f"{target_id}-d{k}"
        folder.mkdir(parents=True)
        (folder / "manifest.json").write_text(json.dumps({"target": target_id, "cve": target_id, "draw": k, "runs": r}))
        draws[f"{target_id} draw {k}"] = {"manifest": mt.full_sha(folder / "manifest.json"),
                                          "record": {"target": target_id, "cve": target_id, "draw": k}}
    (root / "freeze.json").write_text(json.dumps({"name": root.name, "draws": draws, "cut": cut or []}))
    return root
WITH_SINK = "method level, the write method counted too"                    # the scorer's words for method_with_sink
SINK_CAPTION = r"\HeldoutLevel}{the method level (the write method counted too)}"


def scorer_md(name: str, words: str, draws: dict) -> str:
    """A scorer markdown section for NAME at the level WORDS; DRAWS: {draw: {arm: complete-pairs cell}}."""
    lines = [f"## {name}", "", "Scored variants: 4 programs.", ""]
    for d, cells in draws.items():
        lines += [f"### Draw {d}", "", "Record: status scored.", "", f"Primary, {words}:", "",
                  "| Arm | label_cve: recall | label_cve: false alarms | label_cve: complete pairs | Errors |",
                  "|---|---|---|---|---|", *[f"| {arm} | 1/2 | 0/2 | {cell} | 0 |" for arm, cell in cells.items()], ""]
    return "\n".join(lines)


def run_main(case: unittest.TestCase, decisions=None, md: str | None = None, extra: list[str] = (),
             runs: dict | None = FIXTURE_RUNS, ledger_rows: list = FIXTURE_LEDGER) -> Path:
    """make_tables.main on fixture inputs (the fixture ledger, a library batch with fits 1 and 2, and a frozen schedule
    with RUNS), into a temporary folder."""
    out = tmpdir(case)
    ledger(ledger_rows, str(out / "ledger.sqlite3")).close()
    (out / "batch").mkdir()
    (out / "batch" / "attempts.jsonl").write_text("".join(json.dumps({"fit": k, "runs": [f"l-fit{k}-1"]}) + "\n"
                                                          for k in (1, 2)))
    args = ["--summary", str(out / "none.json"), "--replication-queries", str(out / "none.md"),
            "--ledger", str(out / "ledger.sqlite3"), "--library-batch", str(out / "batch"), "--out", str(out),
            *extra]
    if runs is not None:
        args += ["--schedule", str(frozen_schedule(out / "schedule", runs))]
    if decisions is not None:
        (out / "decisions.json").write_text(json.dumps(decisions))
        args += ["--decisions", str(out / "decisions.json")]
    if md is not None:
        (out / "scorer.md").write_text(md)
        args += ["--scorer-md", str(out / "scorer.md")]
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        mt.main(args)
    return out


def row(path: Path, start: str) -> str:
    return next(line for line in path.read_text().splitlines() if line.startswith(start))


def learned_row(path: Path) -> str:
    return next(line for line in path.read_text().splitlines() if "Learned &" in line and "without" not in line)


class NullCountsAndLevel(unittest.TestCase):
    """S6-SCORE-018: an unavailable target's null counts, and the primary level the scorer selected."""

    def test_null_counts_render_unavailable_and_other_targets_still_render(self):
        ok = target("A", "CVE-A", {1: draw(pair_counts={"learned": {"method": counts(2, 4), "operation": counts(0, 4)},
                                                           "original": {"method": counts(1, 4),
                                                                        "operation": counts(0, 4)}})})
        gone = target("B", "CVE-B", {1: draw(status="scored", pair_counts={"learned": None, "original": None},
                                             repairs=None, silenced=None, unsure_silenced=None)},
                      unavailable="no spec: under preparation")          # as the scorer's _without_cases writes it
        decisions = [ok, gone]
        scorer = mt.scorer_from_decisions(decisions)              # no TypeError
        body, _ = mt.heldout_table(decisions, scorer, None)
        learned = next(line for line in body if "Learned &" in line and "without" not in line)
        self.assertIn("2/4", learned)                             # A's draw 1
        self.assertIn("unavailable", learned)                     # B's draw 1: recorded, not scorable
        original = next(line for line in body if "Original" in line)
        self.assertIn("1/4", original)
        self.assertIn("unavailable", original)
        none_row = next(line for line in body if line.startswith(" & None &"))
        self.assertIn("not run", none_row)                        # not recorded for either target

    def test_the_selected_primary_level_is_read(self):
        d = target("A", "CVE-A", {1: draw(pair_counts={"learned": {"method": counts(3, 4), "operation": counts(0, 4),
                                                                   "method_with_sink": counts(0, 4)}})},
                   level="method_with_sink")
        scorer = mt.scorer_from_decisions([d])
        self.assertEqual(scorer["A"]["draws"][1]["complete"]["learned"], (0, 4, 0))
        body, _ = mt.heldout_table([d], scorer, None)
        self.assertIn("0/4", next(line for line in body if "Learned &" in line and "without" not in line))

    def test_a_level_the_scorer_did_not_write_is_tbd_not_a_key_error(self):
        method_only = {"learned": {"method": counts(3, 4), "operation": counts(0, 4)}}
        d = target("A", "CVE-A", {1: draw(pair_counts=method_only)}, level="method_with_sink")
        scorer = mt.scorer_from_decisions([d])
        body, _ = mt.heldout_table([d], scorer, None)
        learned = next(line for line in body if "Learned &" in line and "without" not in line)
        self.assertIn(r"\tbd{pair_counts lacks the level method_with_sink", learned)

    def test_zero_pairs_render_a_dash(self):
        pending = {"learned": {"method": counts(0, 0), "operation": counts(0, 0)}}    # e.g. pending twins only
        d = target("A", "CVE-A", {1: draw(pair_counts=pending)})
        body, _ = mt.heldout_table([d], mt.scorer_from_decisions([d]), None)
        learned = next(line for line in body if "Learned &" in line and "without" not in line)
        self.assertIn(r"\cellcolor{oursrow}--", learned)
        self.assertNotIn("0/0", learned)

    def test_markdown_dash_is_zero_of_zero(self):
        md = "\n".join([
            "## A", "", "Scored variants: 4 programs", "", "### Draw 1", "", "Record: status scored.", "",
            "Primary, method level (QLCoder's rule):", "",
            "| Arm | Legacy pair test | label_cve: recall | label_cve: false alarms | label_cve: complete pairs "
            "| Errors |",
            "|---|---|---|---|---|---|",
            "| learned | yes | 1/2 | 0/2 | – | 0 |",
            "| scratch | yes | 1/2 | 0/2 | 1/1 | 0 |", ""])
        parsed = mt.parse_scorer_md(md)
        self.assertEqual(parsed["A"]["draws"][1]["complete"]["learned"], (0, 0, 0))   # ran, no scored pair
        self.assertEqual(parsed["A"]["draws"][1]["complete"]["scratch"], (1, 1, 0))


class LedgerFixture(unittest.TestCase):
    """The break-even cell of one target, A, on a fixture ledger: each fit costs 1,000 tokens, and the scratch runs of
    each draw 100 (draw k uses fit k); the frozen run ids say which scratch run belongs to which draw."""

    SCRATCH = {1: 100, 2: 100}

    def setUp(self):
        self.db = ledger([("l-A-fit1-1-x", "x", "S6", "stage6-library", 1000),
                          ("l-A-fit2-1-x", "x", "S6", "stage6-library", 1000),
                          *[(f"t-A-{k}", "CVE-A", "Q", "stage6-target", 500) for k in (1, 2)],
                          *[(f"s-CVE-A-{k}", "CVE-A", "S6", "stage6-scratch", n) for k, n in self.SCRATCH.items()]])
        self.batch = tmpdir(self)
        (self.batch / "attempts.jsonl").write_text("".join(json.dumps({"fit": k, "runs": [f"l-A-fit{k}-1-x"]}) + "\n"
                                                           for k in (1, 2)))
        self.frozen = ({("CVE-A", k): {"synthesis": [f"t-A-{k}"], "scratch": [f"s-CVE-A-{k}"]} for k in (1, 2)}, [])

    def cell(self, learned, scratch, unavailable=None, second=None) -> str:
        """Draw 1 with LEARNED and SCRATCH counts, draw 2 with SECOND's (the same by default)."""
        l2, s2 = second or (learned, scratch)
        scorer = {"A": {"draws": {1: {"status": "scored", "complete": {"learned": learned, "scratch": scratch}},
                                  2: {"status": "scored", "complete": {"learned": l2, "scratch": s2}}},
                        "unavailable": unavailable}}
        body, _ = mt.costs_table(self.db, self.batch, [("A", "CVE-A")], self.frozen, scorer)
        return next(line for line in body if line.startswith("Break-even"))


class BreakEvenDenominators(LedgerFixture):
    """S6-SCORE-019: a draw is comparable only if learned and scratch each have a positive scored-pair total."""

    def test_zero_of_zero_is_not_a_tie(self):
        self.assertIn("no break-even (not comparable)", self.cell((0, 0, 0), (0, 0, 0)))
        self.assertIn("no break-even (not comparable)", self.cell((0, 0, 0), (1, 4, 0)))

    def test_positive_totals_give_the_number(self):
        self.assertIn("fit 1: 10.0", self.cell((2, 4, 0), (2, 4, 0)))      # 1,000 / (100 - 0)

    def test_learned_below_scratch(self):
        self.assertIn("{no break-even}", self.cell((1, 4, 0), (2, 4, 0)))

    def test_an_unavailable_target_has_no_comparable_draw(self):                  # S6-PL-008, round 4
        self.assertIn("{no break-even (not comparable)}",
                      self.cell((2, 4, 0), (2, 4, 0), unavailable="the label chain failed"))


class BreakEvenUnknownPairs(LedgerFixture):
    """S6-SCORE-019, round 7: learned ties or beats scratch only if learned.complete >= scratch.complete +
    scratch.unknown; while unknown pairs could put scratch ahead, break-even is undecided (TBD with the reason)."""

    def test_all_unknown_is_undecided(self):                           # the review's simulated timeouts
        cell = self.cell((0, 4, 4), (0, 4, 4))
        self.assertIn(r"\tbd{break-even undecided", cell)
        self.assertIn("(undecided: unknown pairs could put scratch ahead)", cell)
        self.assertNotIn("10.0", cell)

    def test_unknown_scratch_pairs_that_cannot_overtake(self):
        self.assertIn("fit 1: 10.0", self.cell((2, 4, 0), (1, 4, 1)))     # 2 >= 1 + 1
        self.assertIn("fit 1: 10.0", self.cell((2, 4, 2), (2, 4, 0)))     # learned's unknowns cannot hurt it

    def test_unknown_scratch_pairs_that_could_overtake(self):
        self.assertIn("undecided", self.cell((1, 4, 0), (1, 4, 1)))       # 1 < 1 + 1

    def test_unknown_learned_pairs_that_could_catch_up(self):
        self.assertIn("undecided", self.cell((1, 4, 2), (2, 4, 0)))       # 1 + 2 >= 2

    def test_below_even_with_every_unknown_learned_pair(self):
        self.assertIn("{no break-even}", self.cell((0, 4, 1), (2, 4, 0)))  # 0 + 1 < 2


class BreakEvenPerFit(LedgerFixture):
    """S6-PL-008: eligibility is decided once per target across its comparable draws; then fit k's construction tokens
    over the mean saving of its own draw k, on the eligible targets."""

    def test_the_reviews_stand_in(self):                                  # 1,000 / 100 per fit, never 1,000 / 200
        cell = self.cell((1, 4, 0), (1, 4, 0))
        self.assertIn("fit 1: 10.0; fit 2: 10.0", cell)
        self.assertNotIn("5.0", cell)

    def test_a_loss_in_one_draw_disqualifies_both_fits(self):          # the review's case (round 3)
        cell = self.cell((1, 4, 0), (1, 4, 0), second=((0, 4, 0), (1, 4, 0)))   # a 1-1 tie, then a 0-1 loss
        self.assertIn("{no break-even}", cell)
        self.assertNotIn("10.0", cell)

    def test_an_eligible_target_saves_in_each_fits_own_draw(self):
        # draw 1 is not comparable (0 of 0), draw 2 a tie: eligible, and each fit takes its own draw's scratch tokens
        self.assertIn("fit 1: 10.0; fit 2: 10.0}", self.cell((0, 0, 0), (1, 4, 0), second=((1, 4, 0), (1, 4, 0))))

    def test_an_undecided_draw_with_a_tie_elsewhere_stays_undecided(self):
        cell = self.cell((1, 4, 0), (1, 4, 0), second=((1, 4, 0), (1, 4, 1)))
        self.assertIn("(undecided: unknown pairs could put scratch ahead)", cell)
        self.assertNotIn("10.0", cell)


class BreakEvenScratchByDraw(LedgerFixture):
    SCRATCH = {1: 100, 2: 50}

    def test_draw_scratch_costs_differ(self):
        self.assertIn("fit 1: 10.0; fit 2: 20.0", self.cell((1, 4, 0), (1, 4, 0)))


class SelectedLevelFromMarkdown(unittest.TestCase):
    """S6-SCORE-018, round 7: counts at the selected level come from the markdown when decisions.json lacks them (no
    decisions.json, or an older one without that level), and the caption's level with them; otherwise break-even is
    undecided."""

    def older_json(self) -> list:
        """An older scorer's decisions.json at method_with_sink: pair_counts at method and operation only."""
        old = {"method": counts(3, 4), "operation": counts(0, 4)}
        return [target(CVE, CVE, {1: draw(pair_counts={"learned": old, "scratch": old}),
                                  2: draw(pair_counts={"learned": old, "scratch": old})}, level="method_with_sink")]

    def test_markdown_level_words(self):
        legacy = "method level (QLCoder's rule) (the legacy pair test is on the reference pair)"
        for words, level in [(legacy, "method"), ("at the operation", "operation"), (WITH_SINK, "method_with_sink")]:
            parsed = mt.parse_scorer_md(scorer_md("T", words, {1: {"learned": "1/4"}}))
            self.assertEqual((parsed["T"]["level"], parsed["T"]["draws"][1]["level"]), (level, level))
            self.assertEqual(parsed["T"]["draws"][1]["complete"]["learned"], (1, 4, 0))

    def test_older_json_takes_the_markdown_counts_at_its_level(self):     # the review's measured 0/4 tie
        tie = {"learned": "0/4", "scratch": "0/4"}
        md = scorer_md(CVE, WITH_SINK, {1: tie, 2: tie})
        out = run_main(self, self.older_json(), md)
        self.assertIn("0/4", learned_row(out / "tab_heldout_pairs.tex"))
        self.assertNotIn("3/4", learned_row(out / "tab_heldout_pairs.tex"))     # never the method level's count
        self.assertIn("fit 1: 10.0", row(out / "tab_costs.tex", "Break-even"))
        self.assertIn(SINK_CAPTION, (out / "meta.tex").read_text())

    def test_older_json_alone_leaves_break_even_undecided(self):
        out = run_main(self, self.older_json())
        self.assertIn(r"\tbd{pair_counts lacks the level method_with_sink", learned_row(out / "tab_heldout_pairs.tex"))
        self.assertIn("(undecided: no counts at the selected level)", row(out / "tab_costs.tex", "Break-even"))

    def test_markdown_at_another_level_is_not_used(self):
        md = scorer_md(CVE, "method level (QLCoder's rule)", {1: {"learned": "3/4", "scratch": "3/4"}})
        out = run_main(self, self.older_json(), md)
        self.assertIn("(undecided: no counts at the selected level)", row(out / "tab_costs.tex", "Break-even"))
        self.assertIn("not compared (markdown at method, decisions.json at method_with_sink)",
                      (out / "tab_heldout_pairs.tex").read_text())

    def test_markdown_alone_gives_counts_and_the_caption_level(self):
        md = scorer_md(CVE, WITH_SINK, {1: {"learned": "1/4 (1 unknown)", "scratch": "0/4"}})
        out = run_main(self, None, md)
        pairs = (out / "tab_heldout_pairs.tex").read_text()
        self.assertIn(r"\textbf{zip4j (CVE-2018-1002202)}", pairs)          # the markdown's target, by its CVE id
        self.assertIn("1/4 (+1?)", learned_row(out / "tab_heldout_pairs.tex"))
        self.assertIn(SINK_CAPTION, (out / "meta.tex").read_text())
        self.assertIn("fit 1: 10.0", row(out / "tab_costs.tex", "Break-even"))  # 1 >= 0 + 0 in its one draw


class BreakEvenUnavailableTarget(unittest.TestCase):
    """S6-PL-008, round 4: a terminally unavailable target has no comparable draw, so section 4's rule leaves it out and
    each fit is computed over the eligible targets. The review's stand-in: each fit costs 1,000 tokens, target A ties
    in both draws with scratch costing 100 in draw 1 and 50 in draw 2: 10.0 and 20.0, with or without target B."""

    def setUp(self):
        rows = [(f"l-fit{k}", "x", "S6", "stage6-library", 1000) for k in (1, 2)]
        rows += [("s-A-1", "CVE-A", "S6", "stage6-scratch", 100), ("s-A-2", "CVE-A", "S6", "stage6-scratch", 50),
                 *[(f"s-B-{k}", "CVE-B", "S6", "stage6-scratch", 70) for k in (1, 2)]]
        self.db = ledger(rows)
        self.batch = tmpdir(self)
        (self.batch / "attempts.jsonl").write_text("".join(json.dumps({"fit": k, "runs": [f"l-fit{k}"]}) + "\n"
                                                           for k in (1, 2)))
        self.frozen = ({(f"CVE-{x}", k): {"scratch": [f"s-{x}-{k}"]} for x in "AB" for k in (1, 2)}, [])
        tie = {"learned": (1, 4, 0), "scratch": (1, 4, 0)}
        self.a = {"draws": {k: {"status": "scored", "complete": dict(tie)} for k in (1, 2)}, "unavailable": None}
        self.b = {"draws": {k: {"status": "scored", "complete": {}, "unavailable": ["learned", "scratch"]}
                            for k in (1, 2)}, "unavailable": "the label chain failed"}

    def cell(self, scorer: dict, frozen=None) -> tuple[str, list[str]]:
        targets = [(name, name) for name in scorer]
        body, notes = mt.costs_table(self.db, self.batch, targets, frozen or self.frozen, scorer)
        return next(line for line in body if line.startswith("Break-even")), notes

    def test_the_reviews_stand_in(self):
        alone, _ = self.cell({"CVE-A": self.a})
        self.assertIn("{fit 1: 10.0; fit 2: 20.0}", alone)
        both, notes = self.cell({"CVE-A": self.a, "CVE-B": self.b})
        self.assertIn("{fit 1: 10.0 (over CVE-A); fit 2: 20.0 (over CVE-A)}", both)
        self.assertNotIn(r"\tbd", both)
        self.assertTrue(any("CVE-B: no comparable draw (unavailable: the label chain failed)" in n for n in notes))

    def test_a_draw_without_a_record_can_still_change_eligibility(self):
        a = {**self.a, "draws": {1: self.a["draws"][1], 2: {"status": None, "complete": {}}}}
        cell, _ = self.cell({"CVE-A": a})
        self.assertIn(r"\tbd{break-even undecided: draw 2 has no record yet}", cell)

    def test_a_cut_draw_is_terminal_and_saves_nothing_for_its_fit(self):
        a = {**self.a, "draws": {1: self.a["draws"][1], 2: {"status": None, "complete": {}}}}
        frozen = ({("CVE-A", 1): {"scratch": ["s-A-1"]}},
                  [{"what": "cut: CVE-A draw 2", "target": "CVE-A", "draw": 2, "runs": ["s-A-2"]}])
        cell, _ = self.cell({"CVE-A": a}, frozen)
        self.assertIn("{fit 1: 10.0; fit 2: no break-even (not comparable)}", cell)


class BreakEvenUnsettledUsage(unittest.TestCase):
    """S6-PL-008, round 5: a fit's break-even counts only settled usage. While a ledger row behind its construction cost
    or its counted scratch savings is unresolved or reserved, that fit reads TBD ("usage unresolved"), and the other
    fit keeps its measured value. The review's case: each fit costs 1,000 tokens, the target ties in both draws, draw
    1's scratch costs 100 and draw 2's 50 settled plus one open window, which settles at 150."""

    def cell(self, extra: list) -> str:
        rows = [(f"l-fit{k}", "x", "S6", "stage6-library", 1000) for k in (1, 2)]
        rows += [("s-A-1", "CVE-A", "S6", "stage6-scratch", 100), ("s-A-2", "CVE-A", "S6", "stage6-scratch", 50)]
        batch = tmpdir(self)
        (batch / "attempts.jsonl").write_text("".join(json.dumps({"fit": k, "runs": [f"l-fit{k}"]}) + "\n"
                                                      for k in (1, 2)))
        frozen = ({("CVE-A", k): {"scratch": [f"s-A-{k}"]} for k in (1, 2)}, [])
        tie = {"learned": (1, 4, 0), "scratch": (1, 4, 0)}
        scorer = {"CVE-A": {"draws": {k: {"status": "scored", "complete": dict(tie)} for k in (1, 2)},
                            "unavailable": None}}
        body, _ = mt.costs_table(ledger(rows + extra), batch, [("CVE-A", "CVE-A")], frozen, scorer)
        self.body = body
        return next(line for line in body if line.startswith("Break-even"))

    def test_an_unresolved_window(self):
        cell = self.cell([("s-A-2", "CVE-A", "S6", "stage6-scratch", 150, "unresolved")])
        self.assertIn(r"{fit 1: 10.0; fit 2: \tbd{fit 2: usage unresolved} (usage unresolved)}", cell)
        self.assertIn("CVE-A: Scratch, draw 2 (fit 2) & 2 & 50 (+1 unres.) &", "\n".join(self.body))

    def test_the_window_settled(self):
        self.assertIn("{fit 1: 10.0; fit 2: 5.0}", self.cell([("s-A-2", "CVE-A", "S6", "stage6-scratch", 150)]))

    def test_a_reserved_window(self):
        cell = self.cell([("s-A-2", "CVE-A", "S6", "stage6-scratch", 0, "reserved")])
        self.assertIn(r"{fit 1: 10.0; fit 2: \tbd{fit 2: usage unresolved} (usage unresolved)}", cell)

    def test_an_open_construction_window(self):
        cell = self.cell([("l-fit1", "x", "S6", "stage6-library", 0, "reserved")])
        self.assertIn(r"{fit 1: \tbd{fit 1: usage unresolved} (usage unresolved); fit 2: 20.0}", cell)


class BreakEvenScratchNeverStarted(unittest.TestCase):
    """S6-PL-008, round 6: a frozen, completed, uncut draw whose manifest lists no scratch run (scratch never started,
    e.g. the automated factoring rejected the host) saves zero tokens, a measured zero. The review's two-target case:
    both targets tie on three pairs in draw 1 (scratch 100 each); in draw 2 target A's scratch costs 50 and target B's
    never starts; each fit costs 1,000: fit 1 1,000 / 100 = 10.0, fit 2 1,000 / ((50 + 0) / 2) = 40.0."""

    def cell(self, frozen: dict) -> str:
        rows = [(f"l-fit{k}", "x", "S6", "stage6-library", 1000) for k in (1, 2)]
        rows += [("s-A-1", "CVE-A", "S6", "stage6-scratch", 100), ("s-A-2", "CVE-A", "S6", "stage6-scratch", 50),
                 ("s-B-1", "CVE-B", "S6", "stage6-scratch", 100), ("t-B-2", "CVE-B", "Q", "stage6-target", 400)]
        batch = tmpdir(self)
        (batch / "attempts.jsonl").write_text("".join(json.dumps({"fit": k, "runs": [f"l-fit{k}"]}) + "\n"
                                                      for k in (1, 2)))
        tie = {"status": "scored", "complete": {"learned": (3, 3, 0), "scratch": (3, 3, 0)}}
        scorer = {"CVE-A": {"draws": {1: dict(tie), 2: dict(tie)}, "unavailable": None},
                  "CVE-B": {"draws": {1: dict(tie), 2: {"status": "integration_failure", "complete": {}}},
                            "unavailable": None}}
        body, _ = mt.costs_table(ledger(rows), batch, [("CVE-A", "CVE-A"), ("CVE-B", "CVE-B")], (frozen, []), scorer)
        self.body = "\n".join(body)
        return next(line for line in body if line.startswith("Break-even"))

    FROZEN = {("CVE-A", 1): {"scratch": ["s-A-1"]}, ("CVE-A", 2): {"scratch": ["s-A-2"]},
              ("CVE-B", 1): {"scratch": ["s-B-1"]}, ("CVE-B", 2): {"synthesis": ["t-B-2"]}}   # B's draw 2: no scratch

    def test_the_reviews_two_target_case(self):
        self.assertIn("{fit 1: 10.0; fit 2: 40.0}", self.cell(self.FROZEN))
        self.assertIn("CVE-B: Scratch, draw 2 (fit 2) & not run & not run & not run", self.body)

    def test_a_draw_missing_from_the_frozen_record_is_still_missing(self):
        frozen = {key: runs for key, runs in self.FROZEN.items() if key != ("CVE-B", 2)}
        self.assertIn(r"fit 2: \tbd{", self.cell(frozen))


class FrozenRunIds(unittest.TestCase):
    """S6-PL-008: each draw's runs come from its frozen manifest (hash-checked against freeze.json); cut draws and
    superseded schedules are kept apart, never in a saving."""

    ZT = "CVE-2018-1002201"                                               # a development subject (zt-zip)

    def setUp(self):
        self.data = tmpdir(self)
        old = mt.DATA_ROOT
        mt.DATA_ROOT = self.data
        self.addCleanup(setattr, mt, "DATA_ROOT", old)
        cut = [{"label": f"{self.ZT} draw 2", "target": self.ZT, "draw": 2, "runs": {"t-cut": {}}}]
        self.schedule = frozen_schedule(self.data / "data" / "stage6" / "primary", FIXTURE_RUNS, cut)
        self.bundle = self.data / "bundle"
        self.bundle.mkdir()
        (self.bundle / "assembly.json").write_text(json.dumps({
            "exported": [{"schedule": "primary", "target": CVE,
                          "freeze_sha256": mt.full_sha(self.schedule / "freeze.json")}],
            "audit": {"superseded": [{"schedule": "second", "target": self.ZT,
                                      "draws": [{"label": f"{self.ZT} draw 1", "runs": {"s-old-1": {}}}]}]}}))

    def test_load_frozen(self):
        (draws, apart), notes, _ = mt.load_frozen(self.bundle, [])
        self.assertEqual(draws, {(CVE, 1): {"synthesis": ["t-1"], "scratch": [f"s-{CVE}-1"]},
                                 (CVE, 2): {"synthesis": ["t-2"], "scratch": [f"s-{CVE}-2"]}})
        self.assertEqual([(x["what"], x.get("draw"), x["runs"]) for x in apart],
                         [(f"cut: {self.ZT} draw 2", 2, ["t-cut"]),
                          (f"superseded: {self.ZT} draw 1", None, ["s-old-1"])])
        self.assertEqual(notes, [])

    def test_a_manifest_changed_after_the_freeze_is_left_out(self):
        (self.schedule / f"{CVE}-d2" / "manifest.json").write_text(json.dumps({"runs": {"synthesis": "t-other"}}))
        (draws, _), notes, _ = mt.load_frozen(self.bundle, [])
        self.assertEqual(sorted(draws), [(CVE, 1)])
        self.assertTrue(any("changed since the freeze" in n for n in notes))

    def test_the_bundle_keeps_cut_and_superseded_work_apart(self):
        tie = {"learned": {"method": counts(1, 4)}, "scratch": {"method": counts(1, 4)}}
        (self.bundle / "decisions.json").write_text(json.dumps(
            [target(CVE, CVE, {1: draw(pair_counts=tie), 2: draw(pair_counts=tie)})]))
        extra = [("s-old-1", self.ZT, "S6", "stage6-scratch", 100), ("t-cut", self.ZT, "Q", "stage6-target", 300)]
        out = run_main(self, extra=["--bundle", str(self.bundle)], runs=None, ledger_rows=FIXTURE_LEDGER + extra)
        costs = (out / "tab_costs.tex").read_text()
        self.assertIn(r"Kept apart, cut: zt-zip draw 2 & 1 & 300 &", costs)
        self.assertIn(r"Kept apart, superseded: zt-zip draw 1 & 1 & 100 &", costs)
        self.assertIn(r"zip4j: Scratch, draw 1 (fit 1) & 1 & 100 &", costs)
        self.assertIn(r"\multicolumn{3}{c}{fit 1: 10.0; fit 2: 10.0}", costs)   # the superseded scratch run stays apart


class TimesAreCompared(unittest.TestCase):
    """--until is a time: an offset is honoured, a value without one is Singapore time, and the ledger's UTC started_at
    is compared with it as a time (a string comparison matched nothing in the dry run). The fixture's windows start at
    05:00 UTC, i.e. 13:00 in Singapore."""

    def test_utc_instant(self):
        for given in ("2026-11-23T00:05:00+08:00", "2026-11-23T00:05:00", "2026-11-22T16:05:00Z"):
            self.assertEqual(mt.utc_instant(given), "2026-11-22T16:05:00+00:00")

    def test_until_with_an_offset(self):
        early = run_main(self, extra=["--until", "2026-11-25T12:30:00+08:00"]) / "tab_ledger.tex"
        late = run_main(self, extra=["--until", "2026-11-25T13:30:00+08:00"]) / "tab_ledger.tex"
        self.assertNotIn("stage6-scratch", early.read_text())
        self.assertIn("stage6-scratch", late.read_text())


FOS = {"type": "FileOutputStream", "member": "<init>", "operand": "File"}


def sink(must: bool, alerted: bool) -> dict:
    return {"must_alert": must, "alerted": alerted}


def card(forms_right: int, pairs_right: int, forms: dict | None = None) -> dict:
    return {"forms_right": forms_right, "forms_applicable": 11, "pairs_right": pairs_right, "pairs_total": 6,
            "forms": forms or {}}


def summary(attempt: str, scorecard=None, builtin=None, criteria=None, lifts=None, tokens=0) -> dict:
    """An attempt's summary.json as lwt.library writes it (only the fields the table reads)."""
    usable = scorecard is not None
    return {"source_cve": attempt.rsplit("-fit", 1)[0], "attempt": attempt, "criteria": criteria,
            "operation": FOS if usable else None, "operation_rule": "flow" if usable else None,
            "scorecard": scorecard, "builtin": builtin, "fixture": {"usable": usable}, "lifts": lifts or [],
            "tokens": {"total": {"total": tokens}}}


def library(fit: int, runs: dict, admitted=(), rejected=()) -> dict:
    """A fit's LIBRARY.json: RUNS maps run id -> (windows, tokens); attempts in the order of their first run."""
    attempts = list(dict.fromkeys(name[2:].split("-2026")[0] for name in runs))
    return {"fit": fit, "attempts": attempts,
            "entries": [{"attempt": a, "source_cve": a.rsplit("-fit", 1)[0]} for a in admitted],
            "rejected": [{"attempt": a, "why": ["recorded reason"]} for a in rejected],
            "cost": {"runs": {name: {"invocations": n, "tokens": {"total": tok}} for name, (n, tok) in runs.items()},
                     "invocations": sum(n for n, _ in runs.values()),
                     "total": {"total": sum(tok for _, tok in runs.values())}}}


class LibraryFits(unittest.TestCase):
    """Section 4.4's table, from the fits' LIBRARY.json and each attempt's summary.json."""

    ARCHIVER, ZT, ZIP4J, UTILS = "CVE-2018-1002200", "CVE-2018-1002201", "CVE-2018-1002202", "CVE-2022-4244"

    def setUp(self):
        self.batch = tmpdir(self)
        quiet = {name: {"applicable": True, "right": False, "sinks": [sink(True, False)]}
                 for name in ("IGNORED_RESULT", "HELPER_BOOL_IGNORED")}
        quiet["BASE_VULN"] = {"applicable": True, "right": True, "sinks": [sink(True, True)]}
        a1 = {"A1": {"ok": False, "predictions": {"reference-vulnerable": True, "reference-fixed": True},
                     "removal": {"result": "inert"}}, "A2": {"ok": True}, "A3": {"ok": True}, "A4": {"ok": True}}
        a24 = {"A1": {"ok": True}, "A2": {"ok": False}, "A3": {"ok": True},
               "A4": {"ok": False, "pairs_over_builtin": 0}}
        for s in (summary(f"{self.ARCHIVER}-fit1-1", card(11, 6), card(10, 5), tokens=600),
                  summary(f"{self.ZT}-fit1-1", card(11, 6), card(6, 0), a1, tokens=700),
                  summary(f"{self.ZIP4J}-fit1-1", lifts=[{"usable": False, "stage": "grounding"}] * 2, tokens=100),
                  summary(f"{self.UTILS}-fit1-1", card(9, 4, quiet), card(9, 4), a24, tokens=500),
                  summary(f"{self.ZIP4J}-fit2-1", lifts=[{"usable": False, "stage": "wrong_value"}] * 2, tokens=90)):
            (self.batch / "entries" / s["attempt"]).mkdir(parents=True)
            (self.batch / "entries" / s["attempt"] / "summary.json").write_text(json.dumps(s))
        self.fit1 = library(1, {f"l-{self.ARCHIVER}-fit1-1-20261122-1-lift": (1, 100),
                                f"l-{self.ARCHIVER}-fit1-1-20261122-1": (4, 500),
                                f"l-{self.ZT}-fit1-1-20261122-2": (4, 700),
                                f"l-{self.ZIP4J}-fit1-1-20261122-3-lift": (1, 60),
                                f"l-{self.ZIP4J}-fit1-1-20261122-3-lift2": (1, 40),
                                f"l-{self.UTILS}-fit1-1-20261122-4": (5, 500)},
                            admitted=[f"{self.ARCHIVER}-fit1-1"],
                            rejected=[f"{self.ZT}-fit1-1", f"{self.ZIP4J}-fit1-1", f"{self.UTILS}-fit1-1"])
        self.fit2 = library(2, {f"l-{self.ZIP4J}-fit2-1-20261123-5-lift": (2, 90)}, rejected=[f"{self.ZIP4J}-fit2-1"])

    def lines(self, fits=None) -> list[str]:
        body, self.notes, _ = mt.library_table(fits or {1: self.fit1, 2: self.fit2}, self.batch)
        return body

    def test_rows(self):
        body = self.lines()
        self.assertIn("plexus-archiver & 1 & admitted & 11/11 & 10/11 & 6/6 & 5/6 & 5 & 600 \\\\", body)
        self.assertIn(r"zt-zip & 1 & A1: fixed version alerts; summary inert & 11/11 & 6/11 & 6/6 & 0/6 & 4 & 700 \\",
                      body)
        self.assertIn(r"zip4j & 1 & no usable program (grounding) & -- & -- & -- & -- & 2 & 100 \\", body)
        self.assertIn(r"{\scriptsize CVE-2018-1002202} & 2 & no usable program (wrong value) & -- & -- & -- & -- & 2 & "
                      r"90 \\", body)
        self.assertIn(r"plexus-utils & 1 & A2: 2 broken forms quiet; A4: no pair beyond the built-in rule & 9/11 & "
                      r"9/11 & "
                      r"4/6 & 4/6 & 5 & 500 \\", body)
        self.assertEqual(self.notes, [])                                   # windows and tokens add up

    def test_fit_totals_and_operation(self):
        body = self.lines()
        self.assertIn(r"All attempts & 1 & admits plexus-archiver & & & & & 16 & 1,900 \\", body)
        self.assertIn(r" & 2 & admits none & & & & & 2 & 90 \\", body)
        self.assertIn(r"\texttt{new FileOutputStream(File)}, flow.", body[-3])

    def test_a_record_that_does_not_add_up_is_noted(self):
        self.fit1["cost"]["invocations"] += 1
        self.lines()
        self.assertIn("fit 1: the attempts' windows or tokens do not add up to LIBRARY.json's cost", self.notes)

    def test_without_records(self):
        body = self.lines({1: None, 2: None})
        self.assertTrue(any(r"\tbd{library fits" in line for line in body))

    def test_main_writes_the_table(self):
        record = tmpdir(self)
        for k, lib in ((1, self.fit1), (2, self.fit2)):
            (record / f"fit{k}").mkdir()
            (record / f"fit{k}" / "LIBRARY.json").write_text(json.dumps(lib))
        out = run_main(self, extra=["--library-record", str(record), "--library-batch", str(self.batch)])
        self.assertIn("admits plexus-archiver", (out / "tab_library.tex").read_text())


class EndToEnd(unittest.TestCase):
    def test_main_writes_every_table_with_an_unavailable_target(self):
        out = tmpdir(self)
        decisions = [target("A", "CVE-A", {1: draw(pair_counts={"learned": {"method": counts(1, 2),
                                                                             "operation": counts(0, 2)}})}),
                     target("B", "CVE-B", {1: draw(pair_counts={"learned": None})}, unavailable="no spec")]
        (out / "decisions.json").write_text(json.dumps(decisions))
        with contextlib.redirect_stdout(io.StringIO()):
            mt.main(["--decisions", str(out / "decisions.json"), "--summary", str(out / "none.json"),
                     "--replication-queries", str(out / "none.md"), "--ledger", str(out / "none.sqlite3"),
                     "--library-batch", str(out / "none"), "--out", str(out)])
        for name in ("tab_rq1_variants", "tab_heldout_pairs", "tab_heldout_draws", "tab_costs", "tab_ledger", "meta"):
            self.assertTrue((out / f"{name}.tex").is_file(), name)
        self.assertIn(r"\HeldoutLevel}{the method level}", (out / "meta.tex").read_text())
        pairs = (out / "tab_heldout_pairs.tex").read_text()
        self.assertIn("1/2", pairs)
        self.assertIn("unavailable", pairs)


if __name__ == "__main__":
    unittest.main()
