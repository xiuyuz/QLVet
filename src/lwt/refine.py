"""Condition R's selection and admission rules (handoff §11.3–11.4; docs/STAGE4_DESIGN.md).

Pure logic: no model or CodeQL calls. A *case* is a probe or a developmental
challenge, named by its id. A prediction is True (flagged), False (silent) or
None (an error, or unknown applicability: never a negative, §11.3).

- Candidates that are duplicates (the same normalized code of the query and
  its libraries, or the same predictions on every case) are dropped.
- Disagreement on a case is p(1−p), where p is the fraction of candidates
  that executed on it and flag it. Errors are not disagreement.
- Selection takes the most disputed cases (ties by case id, then cases with
  no disagreement), or a seeded random choice: the random-selection control.
- A revision is admitted only if it separates the reference pair, matches
  every example collected so far, and still passes every probe the current
  query passes. Otherwise the previous version stands. Examples are never
  removed (§11.4). A probe the current query already fails is a shared
  error to report, not a reason to reject an improvement elsewhere.
"""

from __future__ import annotations

import random
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

Predictions = Mapping[str, "bool | None"]


@dataclass(frozen=True)
class Candidate:
    name: str
    code: str
    predictions: Predictions


def normalize(code: str) -> str:
    """QL code without comments and with whitespace collapsed."""
    code = re.sub(r"/\*.*?\*/", " ", code, flags=re.S)
    code = re.sub(r"//[^\n]*", " ", code)
    return " ".join(code.split())


def dedup(candidates: Sequence[Candidate], cases: Sequence[str]) -> list[Candidate]:
    """The first of every group of duplicates, in order."""
    kept: list[Candidate] = []
    codes, vectors = set(), set()
    for c in candidates:
        code, vector = normalize(c.code), tuple(c.predictions.get(k) for k in cases)
        if code in codes or vector in vectors:
            continue
        kept.append(c)
        codes.add(code)
        vectors.add(vector)
    return kept


def disagreement(candidates: Sequence[Candidate], cases: Sequence[str]) -> dict[str, float]:
    scores = {}
    for k in cases:
        votes = [c.predictions.get(k) for c in candidates if c.predictions.get(k) is not None]
        p = sum(votes) / len(votes) if len(votes) >= 2 else 0.0
        scores[k] = p * (1 - p)
    return scores


def select(scores: Mapping[str, float], budget: int, *, seed: int | None = None,
           exclude: Sequence[str] = ()) -> list[str]:
    """BUDGET cases to label: the most disputed, or (with SEED) a random choice among all."""
    pool = sorted(k for k in scores if k not in exclude)
    if seed is not None:
        return sorted(random.Random(seed).sample(pool, min(budget, len(pool))))
    return sorted(pool, key=lambda k: (-scores[k], k))[:budget]


@dataclass(frozen=True)
class Example:
    case: str
    expected: bool               # the developmental label: should the query flag this case?
    observed: bool | None        # what the query predicted when the case was selected

    @property
    def counterexample(self) -> bool:
        return self.observed is not self.expected


@dataclass
class History:
    """Every labelled example so far; a revision must keep matching all of them."""
    examples: list[Example] = field(default_factory=list)

    def add(self, example: Example) -> None:
        self.examples.append(example)

    def failures(self, predictions: Predictions) -> list[str]:
        return [e.case for e in self.examples if predictions.get(e.case) is not e.expected]


def admit(predictions: Predictions, *, reference_separated: bool, history: History,
          probes: Mapping[str, bool], current: Predictions) -> tuple[bool, list[str]]:
    """Whether a revision may replace the current query, and why not. PROBES are the expected outcomes of
    the probes that apply; only those the CURRENT query passes bind (no regression)."""
    reasons = [] if reference_separated else ["reference pair not separated"]
    reasons += [f"example {k} no longer matches its label" for k in history.failures(predictions)]
    reasons += [f"probe {k} regresses" for k, expected in sorted(probes.items())
                if current.get(k) is expected and predictions.get(k) is not expected]
    return not reasons, reasons
