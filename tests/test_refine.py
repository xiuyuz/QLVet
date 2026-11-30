"""Condition R's selection and admission rules (lwt.refine)."""

from __future__ import annotations

from lwt.refine import Candidate, Example, History, admit, dedup, disagreement, normalize, select

CASES = ["a", "b", "c", "d"]


def test_duplicates_by_normalized_code_or_by_predictions_are_dropped():
    seed = Candidate("seed", "from X x\n// note\nselect x", {"a": True, "b": False, "c": True, "d": None})
    same_code = Candidate("alt1", "from X x  /* other note */ select x", {"a": False, "b": False, "c": True, "d": True})
    same_vector = Candidate("alt2", "from Y y select y", dict(seed.predictions))
    new = Candidate("alt3", "from Z z select z", {"a": False, "b": True, "c": True, "d": True})
    assert normalize(seed.code) == normalize(same_code.code) == "from X x select x"
    assert [c.name for c in dedup([seed, same_code, same_vector, new], CASES)] == ["seed", "alt3"]


def test_disagreement_ignores_errors_and_needs_two_votes():
    cands = [Candidate("1", "", {"a": True, "b": True, "c": None, "d": True}),
             Candidate("2", "", {"a": False, "b": True, "c": None, "d": None}),
             Candidate("3", "", {"a": True, "b": True, "c": True, "d": None})]
    s = disagreement(cands, CASES)
    assert abs(s["a"] - 2 / 9) < 1e-9          # p = 2/3
    assert s["b"] == 0.0                        # unanimous
    assert s["c"] == 0.0 and s["d"] == 0.0      # one valid vote is not a disagreement; errors are not votes


def test_selection_by_disagreement_and_the_random_control():
    scores = {"a": 0.25, "b": 0.0, "c": 2 / 9, "d": 0.25}
    assert select(scores, 2) == ["a", "d"]                       # ties by id
    assert select(scores, 3, exclude=["a"]) == ["d", "c", "b"]   # then undisputed cases
    r1, r2 = select(scores, 2, seed=7), select(scores, 2, seed=7)
    assert r1 == r2 and len(r1) == 2 and set(r1) <= set(scores)  # seeded, reproducible


def test_a_revision_must_keep_every_example_and_probe():
    history = History()
    history.add(Example("a", expected=False, observed=True))     # a counterexample
    history.add(Example("b", expected=True, observed=True))      # a confirming example
    assert history.examples[0].counterexample and not history.examples[1].counterexample
    probes = {"VULN": True, "FIX": False, "T03": False}
    current = {"VULN": True, "FIX": False, "T03": True}              # the current query already fails T03
    ok, why = admit({"a": False, "b": True, "VULN": True, "FIX": False, "T03": True}, reference_separated=True,
                    history=history, probes=probes, current=current)
    assert ok and why == []                                         # a shared, pre-existing probe failure does not block
    ok, why = admit({"a": False, "b": None, "VULN": True, "FIX": True, "T03": True}, reference_separated=False,
                    history=history, probes=probes, current=current)
    assert not ok and why == ["reference pair not separated", "example b no longer matches its label",
                              "probe FIX regresses"]
