"""Scoring rules (handoff §14).

- Errors and missing artifacts are unsuccessful outcomes on positive and
  negative cases alike; they never become true negatives.
- Pending, disputed, or unknown labels are excluded from accuracy and
  reported as excluded.
- Both unconditional end-to-end rates and rates conditional on valid
  execution are reported, each with its denominator.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from lwt.schemas import ChallengePrivate, Prediction, PredictionKind, TargetLabel


@dataclass(frozen=True)
class Score:
    n_positive: int
    n_negative: int
    tp: int
    fn: int
    tn: int
    fp: int
    errors_on_positive: int
    errors_on_negative: int
    excluded_unscorable: int
    missing_prediction: int

    @staticmethod
    def _rate(num: int, den: int) -> float | None:
        return num / den if den else None

    # End-to-end: errors count as failures.
    @property
    def recall_end_to_end(self) -> float | None:
        return self._rate(self.tp, self.n_positive)

    @property
    def specificity_end_to_end(self) -> float | None:
        return self._rate(self.tn, self.n_negative)

    @property
    def balanced_accuracy_end_to_end(self) -> float | None:
        r, s = self.recall_end_to_end, self.specificity_end_to_end
        return (r + s) / 2 if r is not None and s is not None else None

    @property
    def success_end_to_end(self) -> float | None:
        return self._rate(self.tp + self.tn, self.n_positive + self.n_negative)

    # Conditional on a valid execution (denominators exclude errors).
    @property
    def recall_valid(self) -> float | None:
        return self._rate(self.tp, self.tp + self.fn)

    @property
    def false_positive_rate_valid(self) -> float | None:
        return self._rate(self.fp, self.fp + self.tn)


def score(predictions: Mapping[str, Prediction], labels: Mapping[str, ChallengePrivate],
          *, evaluation_role: str = "final_evaluation") -> Score:
    """Score predictions keyed by challenge id against private labels.

    Only labels with ``evaluation_role`` are considered. A scorable label with
    no prediction is a missing artifact: an error on that case.
    """
    n_pos = n_neg = tp = fn = tn = fp = err_pos = err_neg = excluded = missing = 0
    for cid, label in labels.items():
        if label.evaluation_role != evaluation_role:
            continue
        if not label.is_scorable():
            excluded += 1
            continue
        pred = predictions.get(cid)
        kind = pred.kind if pred is not None else PredictionKind.ERROR_OR_NO_ARTIFACT
        if pred is None:
            missing += 1
        if label.target_label is TargetLabel.VULNERABLE:
            n_pos += 1
            if kind is PredictionKind.POSITIVE:
                tp += 1
            elif kind is PredictionKind.NEGATIVE:
                fn += 1
            else:
                err_pos += 1
        elif label.target_label is TargetLabel.TARGET_NEGATIVE:
            n_neg += 1
            if kind is PredictionKind.NEGATIVE:
                tn += 1
            elif kind is PredictionKind.POSITIVE:
                fp += 1
            else:
                err_neg += 1
    return Score(n_pos, n_neg, tp, fn, tn, fp, err_pos, err_neg, excluded, missing)
