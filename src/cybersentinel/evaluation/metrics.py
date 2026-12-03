"""Metric definitions used by the evaluation (kept small and explicit)."""

from __future__ import annotations

from collections.abc import Hashable, Iterable, Mapping
from itertools import combinations

from pydantic import BaseModel


class Confusion(BaseModel):
    """Binary confusion counts with derived rates.

    Undefined ratios (division by zero) are reported as ``None`` rather than
    0 or 1, so an empty class is never mistaken for perfect or failed
    performance.
    """

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    @staticmethod
    def _ratio(num: int, den: int) -> float | None:
        return round(num / den, 4) if den else None

    @property
    def precision(self) -> float | None:
        return self._ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return self._ratio(self.tp, self.tp + self.fn)

    @property
    def false_positive_rate(self) -> float | None:
        return self._ratio(self.fp, self.fp + self.tn)

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None or p + r == 0:
            return None
        return round(2 * p * r / (p + r), 4)

    def summary(self) -> dict[str, float | int | None]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "false_positive_rate": self.false_positive_rate,
        }


def binary(truth: Iterable[bool], predicted: Iterable[bool]) -> Confusion:
    c = Confusion()
    for actual, guess in zip(truth, predicted, strict=True):
        if actual and guess:
            c.tp += 1
        elif guess:
            c.fp += 1
        elif actual:
            c.fn += 1
        else:
            c.tn += 1
    return c


def set_overlap(expected: Iterable[set[str]], predicted: Iterable[set[str]]) -> Confusion:
    """Micro-averaged overlap of label sets (e.g. ATT&CK techniques per alert):
    tp = labels in both, fp = predicted only, fn = expected only. tn is not
    meaningful for open label sets and stays 0."""
    c = Confusion()
    for exp, pred in zip(expected, predicted, strict=True):
        c.tp += len(exp & pred)
        c.fp += len(pred - exp)
        c.fn += len(exp - pred)
    return c


def same_cluster_pairs(assignment: Mapping[str, Hashable | None]) -> set[frozenset[str]]:
    """All unordered pairs of items that share a non-None cluster label."""
    clusters: dict[Hashable, list[str]] = {}
    for item, cluster in assignment.items():
        if cluster is not None:
            clusters.setdefault(cluster, []).append(item)
    return {
        frozenset(pair)
        for members in clusters.values()
        for pair in combinations(sorted(members), 2)
    }


def pairwise(truth: set[frozenset[str]], predicted: set[frozenset[str]]) -> Confusion:
    """Pair-counting comparison of two clusterings (tn omitted: not informative)."""
    return Confusion(
        tp=len(truth & predicted), fp=len(predicted - truth), fn=len(truth - predicted)
    )
