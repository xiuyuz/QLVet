"""D-085's success criterion on the fresh test, as code, written before any fresh label can be seen.

The criterion (DECISIONS.md, D-085's "Success criterion"; the reserve rule in its amendment of 24 Nov 17:20):

    At least three scorable CVEs, each with one archived host and at least one verified `label_cve` pair. Then, in
    each fit:
    1. no verified pair that QLCoder or the gated built-in completes is lost;
    2. on at least two of the same CVEs, both fits complete a common pair that both comparators miss, and removing
       only the stored entry (the built-in rule kept) undoes that repair;
    3. no detection of a verified unsafe variant by QLCoder, the gated built-in or, where a factoring exists, the
       empty slot is lost, at the patched method and at each audit-confirmed write. A missing verdict that could
       change the decision makes it inconclusive.

- **Names** are the Stage 6 scorer's settings (`lwt.stage6_scoring`, `lwt.stage6_records`): QLCoder is `original`, the
  gated built-in `gated_builtin`, the method `v2`, the empty slot `none`, and the method with only its stored entry
  removed `builtin`, the same factored query with the built-in rule alone. Fit k is draw k (docs/STAGE6_PROTOCOL.md
  §4). A ladder setting reads its selected arm's predictions (the scorer copies them, marked "selected"), so settings
  that select one arm share its verdicts.
- **Definitions** are the scorer's. A verified pair is a counted pair that contrasts a safe anchor with an unsafe twin
  under `label_cve` in the primary view (`view_pairs`); a verified unsafe variant is a case `scored` labels unsafe
  there. A setting completes a pair when the anchor is quiet and the twin alerts, and no setting completes a pair with
  a member that has no database (`pair_outcome`). Pairs are taken at the scorer's primary level (`--level`, the method
  level by default). Detections are taken at the method level and at the operation, the latter only on the cases whose
  write both blind audits confirm (the scorer's audit gate lists the others in `Target.unconfirmed` and sets their
  operation verdicts aside). An unsafe variant without a database is outside item 3, since no setting can alert on it;
  a verdict the scorer leaves None on a variant with a database (an evaluation error) is missing. The output lists the
  variants left outside item 3, or outside its check at the operation, and why.
- **Each fit's disposition** is its draw record's status, which the criterion requires: QLCoder's query ran where
  the record declares it, and the factoring was accepted where the status follows an accepted one (FACTORED),
  whatever arms have predictions. An accepted factoring whose empty slot is unavailable keeps the slot a comparator
  wherever the empty slot's reading (below) makes it one; its verdicts are then missing.
- **Readings** where the text admits two are D-087's (READINGS), which the report repeats. Among them, "one archived
  host": both fits must score the same QLCoder query, which their records name (`_same_host`); `--two-hosts` lifts
  that requirement for records with a QLCoder synthesis per fit (the six-target replay), and the output says so.
- **The empty slot's reading** in item 3 is an option (`--empty-slot`, EMPTY_SLOT), and the output names the one used:
  `factoring`, the default and D-087's reading 5, makes the empty slot a comparator wherever the factoring was
  accepted, even where the method's ladder fell back to QLCoder's query; `installed` makes it one only where, in
  addition, the method's ladder selected a slot of its own, any arm but QLCoder's query (`_empty_slot`).
- **Three-valued and exact.** Each item and the decision are evaluated twice, with every missing verdict at its best
  for the criterion and then at its worst: the method's own verdicts right and every other arm's wrong, or the
  reverse, the right verdict on a case following its own primary label. In every fit, an arm the criterion reads is
  either the method's or only a comparator or the built-in rule alone (a comparator whose predictions the method takes
  is dropped, since the method cannot lose anything to itself). Which arm plays which part follows from the fit's
  records, its disposition and the arm each ladder selected, never from a verdict, under either reading of the empty
  slot; so the criterion is monotone in that order. It therefore passes at the worst world exactly when it passes
  whatever the missing verdicts are, and fails at the best world exactly when it fails whatever they are; otherwise it
  is inconclusive. A missing verdict that cannot change the decision never makes it inconclusive. When the decision
  is inconclusive, each missing verdict's relevance is checked (`_relevance`): it could change the decision, cannot,
  or is unresolved, where the check was not exact; the output counts each.
- **The reserve rule** (`scored_cves`) decides which CVEs are scored from the queue, the reserves and each CVE's
  disposition.

    python -m lwt.fresh_criterion RECORDS.jsonl [...] --dispositions FILE.json --out NEW_DIR [--schedule FILE]
                                  [--empty-slot {factoring,installed}]

The records are what `python -m lwt.stage6_scoring report` reads (a bundle's draws.jsonl and predictions.jsonl), loaded
through the scorer as it loads them. The command writes criterion.json and criterion.md into a new folder and never
writes over an existing output.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from itertools import product
from pathlib import Path
from typing import NamedTuple

from lwt.stage6_scoring import (HARM_LEVELS, LEVELS, Pair, Target, and3, not3, pair_outcome, pairs_from,
                                report_targets, run_query, scored, view_label, view_pairs)

CRITERION = (
    "At least three scorable CVEs, each with one archived host and at least one verified `label_cve` pair. Then, in "
    "each fit: 1. no verified pair that QLCoder or the gated built-in completes is lost; 2. on at least two of the "
    "same CVEs, both fits complete a common pair that both comparators miss, and removing only the stored entry (the "
    "built-in rule kept) undoes that repair; 3. no detection of a verified unsafe variant by QLCoder, the gated "
    "built-in or, where a factoring exists, the empty slot is lost, at the patched method and at each audit-confirmed "
    "write. A missing verdict that could change the decision makes it inconclusive. (D-085)")
QUEUE = ("CVE-2022-4583", "CVE-2022-21675", "CVE-2022-39367")       # D-085, amendment of 24 Nov 17:20, in order
RESERVES = ("CVE-2025-14311", "CVE-2026-23907", "CVE-2026-79653")   # amendment of 17:53, in order (RDF4J ineligible)
DISPOSITIONS = ("scored", "label failure", "no verified pair", "ineligible")   # how D-085 says each queued CVE ends
METHOD_INDEPENDENT = ("label failure", "no verified pair", "ineligible")        # the ends that admit a reserve
MIN_CVES, MIN_REPAIRED = 3, 2
FITS = {"fit1": 1, "fit2": 2}                     # fit k is draw k (docs/STAGE6_PROTOCOL.md §4)
FACTORED = ("scored", "rejected_synthesis", "fallback")   # the dispositions that follow an accepted factoring, in the
                                                          # order of `stage6_target.draw_status`
QLCODER, GATED, METHOD, BUILTIN, EMPTY = "original", "gated_builtin", "v2", "builtin", "none"
SETTINGS = (QLCODER, GATED, METHOD, BUILTIN, EMPTY)
NAMES = {QLCODER: "QLCoder (its untouched query)", GATED: "the gated built-in (builtin, then original, behind the "
         "ladder)", METHOD: "the method (scoped_union, then scoped_union_top1, then builtin, then original, behind the "
         "ladder)",
         BUILTIN: "\"removing only the stored entry (the built-in rule kept)\": the built-in rule alone in the "
         "factored query, without a ladder (the gated built-in would make the condition empty)",
         EMPTY: "the empty slot (the factored query with no protection rule)"}
UNSCORED = "unscored family"   # a family whose drop by the label builder the operator rejected (S6-LB-010)
CAP = 16                       # missing verdicts in one block that `_relevance` enumerates
EMPTY_SLOT = {                 # the empty slot's readings in item 3 (`--empty-slot`, `_empty_slot`): name, rule
    "factoring": ("D-087's reading 5", "With an accepted factoring, the empty slot is an item-3 comparator even where "
                  "the method's ladder fell back to QLCoder's query."),
    "installed": ("the installed-slot reading", "With an accepted factoring, the empty slot is an item-3 comparator "
                  "only where the method's ladder selected a slot of its own, any arm but QLCoder's query "
                  "(`original`).")}

READINGS = (   # D-087's readings of D-085's text where it admits two, in D-087's order and words
    "Verified pairs and variants are the scorer's primary `label_cve` view, which also leaves out unverified compile "
    "verdicts and pairs whose databases drift.",
    "Items 1 and 2 use the scorer's primary level, the patched method; item 3 uses both levels, as written.",
    "At the operation, item 3 checks only cases whose write both blind audits confirm (\"each audit-confirmed "
    "write\"); the others are still checked at the patched method, and the output lists them. Stage 6's item 3, "
    "worded without \"audit-confirmed\", left such cases undecided; the scorer's recall leaves them out of its cohort "
    "(S6-PL-011).",
    "\"Where a factoring exists\" means an accepted factoring.",
    "With an accepted factoring, the empty slot is a comparator even where the method's ladder fell back to QLCoder's "
    "query: the claim concerns the method's output, which is then QLCoder's query.",
    "The comparators and the removal are checked in each fit's own records.",
    "Item 2 holds when, on at least two CVEs, one common pair is completed by the method in both fits and missed by "
    "both comparators and by `builtin` in each fit. It is decided once, over both fits.",
    "Fewer than three scorable CVEs is a fail, reported with that reason; D-085 then lets the report claim no "
    "superiority.",
    "\"One archived host\": QLCoder's query, accepted or not, ran in each fit, and both fits score the same query "
    "where the records name it.",
    "An unsafe variant without a database is outside item 3, and the output lists it: no setting can alert on it, as "
    "a pair with a missing member is complete for no setting (§5). A verdict missing for some settings only remains a "
    "missing verdict.",
    "A family whose label drop the operator rejected leaves item 3 undecided on its CVE, as in the scorer.",
    "The reserve rule works per freed place: each queued CVE lost for a reason that does not depend on the method "
    "(label failure, no verified pair, ineligible) admits the next reserve, in order.",
    "A disposition other than D-085's four counts as dependent on the method: the CVE keeps its place, is not scored, "
    "admits no reserve, and the output lists it.",
)


# -- the reserve rule ----------------------------------------------------------------------------------------------

def scored_cves(queue: Sequence[str], reserves: Sequence[str], dispositions: Mapping[str, str]) -> list[str]:
    """The CVEs scored, in order, under D-085's reserve rule. Each queued CVE holds a place unless its disposition is
    one that does not depend on the method (METHOD_INDEPENDENT); while fewer than MIN_CVES places are held, the next
    reserve in order takes a freed place, and a reserve that ends for such a reason passes it on. A CVE is scored if
    its disposition is "scored". Any other disposition depends on the method: the CVE holds its place, admits no
    reserve and is not scored. Raises ValueError when a CVE the rule reaches has no disposition."""
    def end(cve: str) -> str:
        if cve not in dispositions:
            raise ValueError(f"{cve} has no disposition, and the reserve rule needs it")
        return dispositions[cve]

    held = [c for c in queue if end(c) not in METHOD_INDEPENDENT]
    for r in reserves:
        if len(held) >= MIN_CVES:
            break
        if end(r) not in METHOD_INDEPENDENT:
            held.append(r)
    return [c for c in held if end(c) == "scored"]


# -- what the criterion reads -------------------------------------------------------------------------------------

class Ref(NamedTuple):
    """One verdict: ARM's prediction of CASE at LEVEL, in FIT, on CVE. A family the scorer could not cover (level
    UNSCORED) is one pseudo verdict, true when it hides a lost detection; it is always missing."""
    cve: str
    fit: str
    arm: str
    case: str
    level: str


class Term(NamedTuple):
    """One thing the criterion asks: item 1, whether a verified pair (CASE, its id) is lost in FIT; item 3, whether a
    detection of an unsafe variant (CASE) at LEVEL is lost in FIT; item 2, whether a pair is a common repair that
    counts (FIT "", both fits)."""
    item: int
    cve: str
    fit: str
    case: str
    level: str


@dataclass
class Fit:
    """One fit of a scored CVE: its draw, as the criterion reads it."""
    name: str
    status: str                     # the draw record's status: its disposition
    arms: dict[str, str]            # setting -> the arm whose predictions it reads
    records: dict[str, Mapping]     # arm -> case -> prediction record
    factoring: bool                 # an accepted factoring (FACTORED), which item 3's empty slot needs (`_empty_slot`)
    query: str | None               # QLCoder's query that ran, as the record names it: the host (None: no host)
    empty_slot: str                 # the empty slot's reading in item 3 (EMPTY_SLOT)


@dataclass
class Cve:
    """One scored CVE: its target as the scorer loaded it, its verified pairs and labels, and its fits."""
    cve: str
    target: Target
    pairs: dict[str, Pair]          # pair id -> a verified pair
    labels: dict[str, str]          # case -> "unsafe" or "safe": the verified labels, one case per program (`scored`)
    views: dict[str, str | None]    # case -> its own primary `label_cve` label (`view_label`), whichever case of its
                                    # program `scored` keeps: the right verdict on it, for a pair's anchor or twin too
    built: dict[str, bool]
    fits: dict[str, Fit]
    why: str                        # why it is not scorable; "" when it is
    host: dict                      # whether both fits score one QLCoder query (`_same_host`)

    @property
    def scorable(self) -> bool:
        return not self.why

    def unsafe(self) -> list[str]:
        """The verified unsafe variants item 3 covers: those with a database (no setting can alert on one without)."""
        return [case for case, label in self.labels.items() if label == "unsafe" and self.built.get(case, True)]


def _fit(t: Target, name: str, empty_slot: str = "factoring") -> Fit:
    """Fit NAME of T, read with EMPTY_SLOT, the empty slot's reading. Its draw record is required: its disposition says
    whether QLCoder's query ran (the record declares it, `run_query`) and whether the factoring was accepted
    (FACTORED), whatever arms have predictions; an accepted factoring whose empty slot is unavailable keeps the slot a
    comparator wherever the reading makes it one (`_empty_slot`), with its verdicts missing."""
    draw = t.draws.get(FITS[name]) or {}
    record, preds = draw.get("record"), draw.get("arms") or {}
    if record is None:
        raise ValueError(f"{t.cve}: {name} (draw {FITS[name]}) has no draw record, whose disposition says whether "
                         "QLCoder's query ran and whether the factoring was accepted")
    arms = {s: next(iter((preds.get(s) or {}).values()), {}).get("selected")
            or ((draw.get("ladders") or {}).get(s) or {}).get("selected") or s for s in SETTINGS}
    return Fit(name, draw["status"], arms, {a: preds.get(a) or preds.get(s) or {} for s, a in arms.items()},
               draw["status"] in FACTORED, run_query(record, QLCODER), empty_slot)


def _same_host(cve: str, fits: Mapping[str, Fit]) -> dict:
    """Whether CVE's fits score one QLCoder query (D-087, reading 9), which every fit's record names by its frozen
    query (`original`, which the predictions repeat): one path passes, and so do two paths whose queries have one
    SHA-256 and one pack digest (Stage 6's identity of a frozen pack, which a copy keeps). Anything else raises
    ValueError."""
    named = {f: x.query for f, x in fits.items()}
    paths = sorted({str(Path(q)) for q in named.values()})
    if len(paths) == 1:
        return {"queries": named, "same": True, "how": "one query path in both fits"}
    from lwt.provenance import file_sha256, tree_digest
    from lwt.qlfiles import pack_root
    try:
        ids = {(file_sha256(Path(q)), tree_digest(pack_root(Path(q)))) for q in paths}
    except (OSError, ValueError) as e:
        raise ValueError(f"{cve}: the fits name different QLCoder queries ({', '.join(paths)}), which cannot be "
                         f"compared ({e}); D-085 scores one archived host per CVE") from e
    if len(ids) > 1:
        raise ValueError(f"{cve}: the fits score different QLCoder queries ({', '.join(paths)}); D-085 scores one "
                         "archived host per CVE")
    return {"queries": named, "same": True, "how": "copies of one pack (one query hash and pack digest)"}


def _cve(t: Target, rule: str, one_host: bool = True, empty_slot: str = "factoring") -> Cve:
    """CVE T as the criterion reads it, with EMPTY_SLOT the empty slot's reading (EMPTY_SLOT). Raises ValueError where
    the results contradict the CVE's disposition "scored": they are unavailable, a fit has no draw, or no pair is
    verified (its disposition is then "no verified pair"); and, with ONE_HOST, where its fits score two QLCoder queries
    (`_same_host`)."""
    if t.unavailable:
        raise ValueError(f"{t.cve} is scored, but its results are unavailable ({t.unavailable})")
    pairs = view_pairs(pairs_from(t.checks, rule), t.variants, "label_cve")
    if not pairs:
        raise ValueError(f"{t.cve} is scored, but its results have no verified label_cve pair: its disposition is "
                         "'no verified pair', which admits a reserve")
    fits = {f: _fit(t, f, empty_slot) for f in FITS}
    hostless = [f for f, x in fits.items() if not x.query]
    host = ({"queries": {f: x.query for f, x in fits.items()}, "same": None, "how": "not checked: "
             + ("no host in " + " and ".join(hostless) if hostless else "two hosts allowed (--two-hosts)")}
            if hostless or not one_host else _same_host(t.cve, fits))
    return Cve(t.cve, t, {p.pair_id: p for p in pairs}, scored(t.variants, "label_cve"),
               {v.case_id: view_label(v, "label_cve") for v in t.variants}, {v.case_id: v.built for v in t.variants},
               fits, f"no archived host: QLCoder's query did not run in {' and '.join(hostless)}" if hostless else "",
               host)


def _terms(c: Cve, level: str) -> list[Term]:
    out = []
    for f in FITS:
        out += [Term(1, c.cve, f, p, level) for p in c.pairs]
        out += [Term(3, c.cve, f, u, lv) for lv in HARM_LEVELS for u in c.unsafe()
                if lv != "operation" or u not in c.target.unconfirmed]
        out += [Term(3, c.cve, f, family, UNSCORED) for family in c.target.item3_undecided]
    return out + [Term(2, c.cve, "", p, level) for p in c.pairs]


# -- the criterion's terms, given every verdict ---------------------------------------------------------------------

Look = Callable[[Ref], bool]


def _complete(c: Cve, fit: Fit, arm: str, p: Pair, level: str, look: Look) -> bool:
    """Whether ARM completes P in FIT: its anchor quiet and its twin alerting; a pair with a member that has no
    database is complete for no arm (the scorer's `pair_outcome`)."""
    if not (c.built.get(p.anchor, True) and c.built.get(p.twin, True)):
        return False
    anchor, twin = (look(Ref(c.cve, fit.name, arm, case, level)) for case in (p.anchor, p.twin))
    return not anchor and twin


def _empty_slot(fit: Fit) -> bool:
    """Whether the empty slot is an item-3 comparator in FIT, under the fit's reading (EMPTY_SLOT): with an accepted
    factoring, always ("factoring", D-087's reading 5), or only where the method's ladder selected a slot of its own,
    any arm but QLCoder's query ("installed"). Either follows from the fit's records, never from a verdict."""
    return fit.factoring and (fit.empty_slot == "factoring" or fit.arms[METHOD] != fit.arms[QLCODER])


def _comparators(fit: Fit, item: int) -> list[str]:
    """The arms whose completions (item 1) or detections (item 3) the method must keep in FIT: QLCoder's and the gated
    built-in's, and for item 3 the empty slot's where a factoring exists, as the fit's reading has it (`_empty_slot`).
    An arm the method reads itself drops out: the method cannot lose anything to itself."""
    settings = (QLCODER, GATED, *((EMPTY,) if item == 3 and _empty_slot(fit) else ()))
    return list(dict.fromkeys(fit.arms[s] for s in settings if fit.arms[s] != fit.arms[METHOD]))


def _repair(c: Cve, p: Pair, level: str, look: Look) -> tuple[bool, bool]:
    """(the method completes P in both fits and both comparators miss it in each; the built-in rule alone misses it in
    each). Neither holds when, in some fit, the method reads a comparator's or the built-in rule's own predictions."""
    if any(f.arms[METHOD] in (f.arms[QLCODER], f.arms[GATED], f.arms[BUILTIN]) for f in c.fits.values()):
        return False, False
    repaired = undone = True
    for fit in c.fits.values():
        kept = _complete(c, fit, fit.arms[METHOD], p, level, look)
        caught = [_complete(c, fit, fit.arms[s], p, level, look) for s in (QLCODER, GATED)]
        alone = _complete(c, fit, fit.arms[BUILTIN], p, level, look)
        repaired, undone = repaired and kept and not any(caught), undone and not alone
    return repaired, undone


def _value(cs: Mapping[str, Cve], x: Term, look: Look) -> bool:
    """X's value when LOOK gives every verdict: items 1 and 3, whether its pair or detection is lost; item 2, whether
    its pair is a common repair that counts. Every verdict X reads is read whatever the values (`_reads`)."""
    c = cs[x.cve]
    if x.level == UNSCORED:
        return look(Ref(c.cve, "", UNSCORED, x.case, UNSCORED))
    if x.item == 2:
        return all(_repair(c, c.pairs[x.case], x.level, look))
    fit = c.fits[x.fit]
    others, method = _comparators(fit, x.item), fit.arms[METHOD]
    if not others:                 # the method reads every comparator's predictions: it can lose nothing
        return False
    if x.item == 1:
        caught = [_complete(c, fit, a, c.pairs[x.case], x.level, look) for a in others]
        kept = _complete(c, fit, method, c.pairs[x.case], x.level, look)
    else:
        caught = [look(Ref(c.cve, fit.name, a, x.case, x.level)) for a in others]
        kept = look(Ref(c.cve, fit.name, method, x.case, x.level))
    return any(caught) and not kept


def _reads(cs: Mapping[str, Cve], x: Term) -> list[Ref]:
    seen: list[Ref] = []

    def look(r: Ref) -> bool:
        seen.append(r)
        return False

    _value(cs, x, look)
    return list(dict.fromkeys(seen))


def _known(cs: Mapping[str, Cve], r: Ref) -> bool | None:
    if r.level == UNSCORED:
        return None
    return ((cs[r.cve].fits[r.fit].records.get(r.arm) or {}).get(r.case) or {}).get(r.level)


def _world(cs: Mapping[str, Cve], best: bool) -> Look:
    """Every verdict as recorded, and every missing one at its BEST for the criterion, or at its worst: the method's own
    verdicts right and every other arm's wrong, or the reverse; an unscored family hides no lost detection, or one.
    The right verdict on a case is an alert exactly when its own primary label is unsafe (`Cve.views`): a pair's twin
    is unsafe and its anchor safe even where `scored` keeps an earlier identical program's case instead."""
    def look(r: Ref) -> bool:
        known = _known(cs, r)
        if known is not None:
            return known
        if r.level == UNSCORED:
            return not best
        right = cs[r.cve].views.get(r.case) == "unsafe"
        return right if (r.arm == cs[r.cve].fits[r.fit].arms[METHOD]) == best else not right

    return look


def _items(cs: Mapping[str, Cve], values: Mapping[Term, bool]) -> dict[str, bool]:
    """Whether each condition holds, given each term's value: "scorable", "1/FIT", "2" and "3/FIT"."""
    def kept(item: int, fit: str) -> bool:
        return not any(v for x, v in values.items() if x.item == item and x.fit == fit)

    repaired = {x.cve for x, v in values.items() if x.item == 2 and v}
    return {"scorable": sum(c.scorable for c in cs.values()) >= MIN_CVES, **{f"1/{f}": kept(1, f) for f in FITS},
            "2": len(repaired) >= MIN_REPAIRED, **{f"3/{f}": kept(3, f) for f in FITS}}


def _three(always: bool, possibly: bool) -> bool | None:
    """True if it holds whatever the missing verdicts are, False if it holds for none of their values, else None."""
    return True if always else False if not possibly else None


# -- which missing verdicts could change an inconclusive decision ------------------------------------------------------

COULD, CANNOT, UNRESOLVED = "could change", "cannot change", "unresolved"     # a missing verdict's relevance


def _block(cs: Mapping[str, Cve], xs: Sequence[Term], look: Look) -> tuple[bool, bool]:
    """A block's outcome when LOOK gives every verdict: (nothing is lost, a repair of its CVE counts)."""
    return (not any(_value(cs, x, look) for x in xs if x.item != 2),
            any(_value(cs, x, look) for x in xs if x.item == 2))


def _relevance(cs: Mapping[str, Cve], terms: Sequence[Term], unknown: Mapping[Term, list[Ref]],
               status: Mapping[Term, bool | None]) -> dict[Ref, str]:
    """For an inconclusive decision, each missing verdict's relevance: COULD (some values of the other missing verdicts
    make the decision turn on it), CANNOT (no values do) or UNRESOLVED (not settled exactly).

    Terms joined by a missing verdict they share form a block, and blocks vary independently. The decision is
    inconclusive, so every block can lose nothing at once (the best world) and at least three CVEs are scorable: it
    then passes exactly when at least MIN_REPAIRED CVEs have a repair that counts. A block of at most CAP missing
    verdicts is enumerated, so the outcomes it can reach (nothing lost, a repair counts) are exact. A larger one is
    not; the criterion is monotone, so the best and worst worlds bound the repairs it can reach with nothing lost: some
    for certain, the others not ruled out. A verdict of an enumerated block is COULD when the decision turns on it with
    every other block's outcomes certain, CANNOT when it turns on it with none of the outcomes not ruled out, and
    UNRESOLVED otherwise; one of a larger block is UNRESOLVED. A verdict that only decided terms read is CANNOT."""
    root: dict[Ref, Ref] = {}

    def find(r: Ref) -> Ref:
        while root.setdefault(r, r) != r:
            r = root[r]
        return r

    for refs in unknown.values():
        for r in refs[1:]:
            root[find(r)] = find(refs[0])
    blocks: dict[Ref, list[Term]] = {}
    for x in terms:
        if unknown[x]:
            blocks.setdefault(find(unknown[x][0]), []).append(x)
    best, worst = _world(cs, True), _world(cs, False)
    fixed = {c: any(_value(cs, x, best) for x in terms if x.item == 2 and x.cve == c and not unknown[x]) for c in cs}

    tables, sure, maybe = {}, {}, {}             # block -> its outcomes; the repairs it reaches with nothing lost,
    for b, xs in blocks.items():                 # for certain and not ruled out
        refs = sorted({r for x in xs for r in unknown[x]})
        table = None
        if len(refs) <= CAP:
            table = {}
            for bits in product((False, True), repeat=len(refs)):
                given = dict(zip(refs, bits))
                table[bits] = _block(cs, xs, lambda r, given=given: given[r] if r in given else _known(cs, r))
            sure[b] = maybe[b] = {r for kept, r in table.values() if kept}
        else:
            (_, high), (kept, low) = _block(cs, xs, best), _block(cs, xs, worst)
            sure[b] = {high, *((low,) if kept else ())}
            maybe[b] = {True} if low else {False} if not high else {False, True}
        tables[b] = (refs, table)

    def values(cve: str, opts: Mapping[Ref, set[bool]], skip: Ref | None = None) -> set[bool]:
        """The values CVE's "a repair counts" takes with nothing lost, each block but SKIP reaching OPTS."""
        if fixed[cve]:
            return {True}
        sets = [opts[b] for b, xs in blocks.items() if b != skip and xs[0].cve == cve]
        return {v for v, ok in ((True, any(True in s for s in sets)), (False, all(False in s for s in sets))) if ok}

    def turns(b: Ref, i: int, opts: Mapping[Ref, set[bool]]) -> bool:
        """Whether the decision turns on block B's verdict I, the other blocks reaching OPTS."""
        table, cve = tables[b][1], blocks[b][0].cve
        mine = values(cve, opts, b)
        others = [values(c, opts) for c in cs if c != cve and cs[c].scorable]
        low, high = sum(v == {True} for v in others), sum(True in v for v in others)

        def passes(o: tuple[bool, bool], x: bool, n: int) -> bool:
            return o[0] and (x or o[1]) + n >= MIN_REPAIRED

        return any(passes(table[bits], x, n) != passes(table[(*bits[:i], True, *bits[i + 1:])], x, n)
                   for bits in table if not bits[i] for x in mine for n in range(low, high + 1))

    readers: dict[Ref, list[Term]] = {}
    for x, refs in unknown.items():
        for r in refs:
            readers.setdefault(r, []).append(x)
    out = {}
    for b, (refs, table) in tables.items():
        for i, r in enumerate(refs):
            out[r] = (CANNOT if all(status[x] is not None for x in readers[r]) else UNRESOLVED if table is None
                      else COULD if turns(b, i, sure) else UNRESOLVED if turns(b, i, maybe) else CANNOT)
    return out


# -- the decision and its evidence ----------------------------------------------------------------------------------

def decide(targets: Iterable[Target], cves: Sequence[str], *, level: str = "method", rule: str = "named_edit",
           one_host: bool = True, empty_slot: str = "factoring") -> dict:
    """D-085's criterion on the scored CVEs CVES (`scored_cves`), from TARGETS as the scorer loads them
    (`lwt.stage6_scoring.load_targets`; fit k is draw k): {"decision": "pass", "fail" or "inconclusive", "why",
    "items", "cves" (per CVE: the host check, the variants outside item 3 and why, and per fit each setting's arm and
    completed pairs, whether the empty slot is a comparator, the lost pairs and detections with their places; the
    common repairs and whether the built-in rule alone undoes each), "missing" (each missing verdict the criterion
    reads, and whether it could change the decision), "empty_slot" (its reading)}. LEVEL is the scorer's primary
    level, for pairs; RULE its twin rule; ONE_HOST requires both fits of a CVE to score one QLCoder query where the
    records name it (False: records with a synthesis per fit, such as the six-target replay); EMPTY_SLOT is the empty
    slot's reading in item 3 (EMPTY_SLOT). Raises ValueError where the results contradict a CVE's disposition "scored"
    (`_cve`)."""
    if empty_slot not in EMPTY_SLOT:
        raise ValueError(f"the empty slot's reading is one of {', '.join(EMPTY_SLOT)}, not {empty_slot!r}")
    by_cve: dict[str, Target] = {}
    for t in targets:
        if t.cve in cves:
            if t.cve in by_cve:
                raise ValueError(f"{t.cve} is scored as two targets ({by_cve[t.cve].name}, {t.name})")
            by_cve[t.cve] = t
    if absent := [c for c in cves if c not in by_cve]:
        raise ValueError(f"no scored results for {', '.join(absent)}")
    cs = {c: _cve(by_cve[c], rule, one_host, empty_slot) for c in cves}
    terms = [x for c in cs.values() if c.scorable for x in _terms(c, level)]
    best, worst = _world(cs, True), _world(cs, False)
    at = {x: (_value(cs, x, best), _value(cs, x, worst)) for x in terms}
    hi, lo = (_items(cs, {x: v[i] for x, v in at.items()}) for i in (0, 1))
    decision = "pass" if all(lo.values()) else "fail" if not all(hi.values()) else "inconclusive"
    # a pair or detection lost (items 1, 3) is least likely in the best world; a repair that counts (item 2) most
    status = {x: _three(*at[x]) if x.item != 2 else _three(at[x][1], at[x][0]) for x in terms}
    unknown = {x: [r for r in _reads(cs, x) if _known(cs, r) is None] for x in terms}
    relevance = _relevance(cs, terms, unknown, status) if decision == "inconclusive" else {}   # decided: none can
    items = {k: _three(lo[k], hi[k]) for k in hi}
    missing = _missing(cs, unknown, status, relevance)
    return {"criterion": CRITERION, "decision": decision, "level": level, "twin_rule": rule, "one_host": one_host,
            "cves_scored": list(cves),
            "items": {"scorable": items["scorable"], "1": {f: items[f"1/{f}"] for f in FITS}, "2": items["2"],
                      "3": {f: items[f"3/{f}"] for f in FITS}},
            "why": _why(cs, items, status),
            "cves": {c.cve: _cve_evidence(c, [x for x in terms if x.cve == c.cve], status, level) for c in cs.values()},
            "missing": missing, "missing_counts": {k: sum(m["relevance"] == k for m in missing)
                                                   for k in (COULD, CANNOT, UNRESOLVED)},
            "empty_slot": {"option": empty_slot, "reading": EMPTY_SLOT[empty_slot][0],
                           "rule": EMPTY_SLOT[empty_slot][1]},
            "names": NAMES, "fits": FITS, "readings": {"decided_by": "D-087", "readings": list(READINGS)}}


def _verdict(fit: Fit, setting: str, case: str, level: str) -> bool | None:
    return ((fit.records.get(fit.arms[setting]) or {}).get(case) or {}).get(level)


def _outcome(c: Cve, fit: Fit, setting: str, p: Pair, level: str) -> str:
    verdicts = {case: _verdict(fit, setting, case, level) for case in (p.anchor, p.twin)}
    return {True: "complete", False: "no", None: "unknown"}[pair_outcome(p, verdicts, c.built)]


def _where(c: Cve, case: str, level: str) -> str:
    op = c.target.operation()
    if level == "operation":
        lines = next((r.get("operation_lines") for f in c.fits.values() for recs in f.records.values()
                      if (r := recs.get(case)) and r.get("operation_lines")), None)
        span = f", lines {lines[0]}-{lines[-1]}" if lines else ""
        return f"at the audit-confirmed write ({op.file}{span})" if op else "at the audit-confirmed write"
    return f"at the patched method ({op.file}::{op.method})" if op else "at the patched method"


def _variant(c: Cve, case: str) -> str:
    v = next((v for v in c.target.variants if v.case_id == case), None)
    return f"{v.family} on {v.base}" if v else case


def _outside_item_3(c: Cve) -> dict:
    """The verified unsafe variants item 3 leaves out, and why: without a database, at both levels (no setting can
    alert on them); with a write the blind audits do not confirm, at the operation only (still checked at the patched
    method). D-087, readings 3 and 10."""
    unsafe = [case for case, label in c.labels.items() if label == "unsafe"]
    return {"no_database": [{"case": u, "variant": _variant(c, u)} for u in unsafe if not c.built.get(u, True)],
            "write_not_confirmed": [{"case": u, "variant": _variant(c, u), "why": c.target.unconfirmed[u]}
                                    for u in c.unsafe() if u in c.target.unconfirmed]}


def _cve_evidence(c: Cve, terms: Sequence[Term], status: Mapping[Term, bool | None], level: str) -> dict:
    out = {"target": c.target.name, "scorable": c.scorable, "why": c.why or None, "host": c.host,
           "pairs": {pid: {"anchor": p.anchor, "twin": p.twin, "family": p.family} for pid, p in c.pairs.items()},
           "outside_item_3": _outside_item_3(c), "fits": {}, "repairs": []}
    if not c.scorable:
        return out
    for f, fit in c.fits.items():
        mine = [x for x in terms if x.fit == f]
        out["fits"][f] = {
            "status": fit.status, "arms": dict(fit.arms), "factoring": fit.factoring,
            "empty_slot_comparator": _empty_slot(fit),
            "completes": {s: {pid: _outcome(c, fit, s, p, level) for pid, p in c.pairs.items()} for s in SETTINGS},
            "lost_pairs": [{"pair": x.case, "lost": status[x],
                            "completed_by": {s: _outcome(c, fit, s, c.pairs[x.case], level) for s in (QLCODER, GATED)},
                            "method": _outcome(c, fit, METHOD, c.pairs[x.case], level)}
                           for x in mine if x.item == 1 and status[x] is not False],
            "lost_detections": [
                {"case": x.case, "lost": status[x], "variant": f"family {x.case}", "level": x.level,
                 "where": f"never scored ({c.target.item3_undecided[x.case]})"}
                if x.level == UNSCORED else
                {"case": x.case, "lost": status[x], "variant": _variant(c, x.case), "level": x.level,
                 "where": _where(c, x.case, x.level),
                 "detected_by": {s: _verdict(fit, s, x.case, x.level) for s in (QLCODER, GATED, EMPTY)
                                 if s != EMPTY or _empty_slot(fit)},
                 "method": _verdict(fit, METHOD, x.case, x.level)}
                for x in mine if x.item == 3 and status[x] is not False]}
    for x in (x for x in terms if x.item == 2):
        p = c.pairs[x.case]
        (repaired_best, undone_best), (repaired_worst, undone_worst) = (
            _repair(c, p, level, _world({c.cve: c}, best)) for best in (True, False))
        repaired = _three(repaired_worst, repaired_best)
        out["repairs"].append({
            "pair": x.case, "family": p.family, "counts": status[x], "repaired": repaired,
            "builtin_misses": and3(not3(pair_outcome(p, {case: _verdict(fit, BUILTIN, case, level) for case in
                                                         (p.anchor, p.twin)}, c.built)) for fit in c.fits.values()),
            **({"undone_by_builtin": _three(undone_worst, undone_best)} if repaired else {}),   # only for a repair
            "per_fit": {f: {s: _outcome(c, fit, s, p, level) for s in (METHOD, QLCODER, GATED, BUILTIN)}
                        for f, fit in c.fits.items()}})
    return out


def _missing(cs: Mapping[str, Cve], unknown: Mapping[Term, list[Ref]], status: Mapping[Term, bool | None],
             relevance: Mapping[Ref, str]) -> list[dict]:
    """Each missing verdict the criterion reads, with its relevance (`_relevance`; CANNOT when the decision is decided,
    since the decision is exact) and the terms that read it."""
    readers: dict[Ref, list[Term]] = {}
    for x, refs in unknown.items():
        for r in refs:
            readers.setdefault(r, []).append(x)
    out = []
    for r, xs in sorted(readers.items()):
        row = {"cve": r.cve, "relevance": relevance.get(r, CANNOT),
               "terms": [{"item": x.item, "fit": x.fit or "both", "case": x.case, "level": x.level,
                          "status": status[x]} for x in xs]}
        if r.level == UNSCORED:
            row |= {"family": r.case, "why": cs[r.cve].target.item3_undecided[r.case]}
        else:
            fit = cs[r.cve].fits[r.fit]
            row |= {"fit": r.fit, "arm": r.arm, "settings": [s for s in SETTINGS if fit.arms[s] == r.arm],
                    "case": r.case, "level": r.level}
        out.append(row)
    return out


def _why(cs: Mapping[str, Cve], items: Mapping[str, bool | None], status: Mapping[Term, bool | None]) -> list[str]:
    word = {False: "fails", None: "is undecided"}
    out = []
    if items["scorable"] is False:
        n = sum(c.scorable for c in cs.values())
        out.append(f"only {n} of the scored CVEs {'is' if n == 1 else 'are'} scorable (at least {MIN_CVES} needed)"
                   + "".join(f"; {c.cve}: {c.why}" for c in cs.values() if not c.scorable))
    for f in FITS:
        for item, what in ((1, "a verified pair that QLCoder or the gated built-in completes"),
                           (3, "a detection of a verified unsafe variant")):
            if items[f"{item}/{f}"] is not True:
                bad = [x for x, v in status.items() if x.item == item and x.fit == f and v is not False]
                out.append(f"item {item} {word[items[f'{item}/{f}']]} in {f}: {what} is "
                           + ("lost" if items[f"{item}/{f}"] is False else "possibly lost") + ": "
                           + "; ".join(f"{x.cve} {x.case}" + ("" if x.item == 1 else f" ({x.level})")
                                       + ("" if status[x] else " (undecided)") for x in bad))
    if items["2"] is not True:
        counted = sorted({x.cve for x, v in status.items() if x.item == 2 and v})
        maybe = sorted({x.cve for x, v in status.items() if x.item == 2 and v is None} - set(counted))
        out.append(f"item 2 {word[items['2']]}: a common repair that counts on {len(counted)} CVE(s)"
                   + (f" ({', '.join(counted)})" if counted else "") + f", at least {MIN_REPAIRED} needed"
                   + (f"; possibly also on {', '.join(maybe)}" if maybe else ""))
    return out


# -- the report -----------------------------------------------------------------------------------------------------

def _word(v: bool | None) -> str:
    return {True: "yes", False: "no", None: "undecided"}[v]


def render(r: Mapping) -> str:
    """criterion.md from criterion.json's body R."""
    out = ["# D-085's success criterion on the fresh test", "", f"Decision: **{r['decision']}**.", ""]
    out += [f"- {w}." for w in r["why"]] + ([""] if r["why"] else [])
    if r.get("command"):
        out += [f"Generated by `{r['command']}` at {r['at']} (`src/lwt/fresh_criterion.py`).", ""]
    out += [f"> {r['criterion']}", ""]
    if rule := r.get("reserve_rule"):
        other = [f"{c} ({d})" for c, d in rule["method_dependent"].items()]
        out += ["## The CVEs scored", "", f"Queue: {', '.join(rule['queue'])}. Reserves: "
                f"{', '.join(rule['reserves']) or 'none'}. Dispositions: "
                + "; ".join(f"{c} {d}" for c, d in rule["dispositions"].items()) + "."
                + (" Dependent on the method (not one of D-085's four; they keep their place, are not scored and "
                   f"admit no reserve): {', '.join(other)}." if other else "")
                + f" Scored under the reserve rule: {', '.join(rule['scored']) or 'none'}.", ""]
    if not r["one_host"]:
        out += ["Both fits of a CVE may score different QLCoder queries here (`--two-hosts`): D-087's one-host check "
                "(reading 9) is off.", ""]
    i, slot = r["items"], r["empty_slot"]
    out += ["## Items", "", f"Pairs: {LEVELS.get(r['level'], r['level'])}. Detections: at the patched method and at "
            "the audit-confirmed write.", "", f"The empty slot's reading (`--empty-slot {slot['option']}`): "
            f"{slot['reading']}. {slot['rule']}", "", "| Item | fit1 | fit2 |", "|---|---|---|",
            f"| At least {MIN_CVES} scorable CVEs | {_word(i['scorable'])} (both) | |",
            f"| 1. No verified pair that QLCoder or the gated built-in completes is lost | {_word(i['1']['fit1'])} | "
            f"{_word(i['1']['fit2'])} |",
            f"| 2. A common repair, undone without the stored entry, on at least {MIN_REPAIRED} CVEs | "
            f"{_word(i['2'])} (both) | |",
            f"| 3. No detection of a verified unsafe variant is lost | {_word(i['3']['fit1'])} | "
            f"{_word(i['3']['fit2'])} |", ""]
    for cve, c in r["cves"].items():
        out += [f"## {cve}" + (f" ({c['target']})" if c["target"] != cve else ""), ""]
        if not c["scorable"]:
            out += [f"Not scorable: {c['why']}.", ""]
            continue
        out += ["Verified pairs: " + ", ".join(f"{pid} ({p['family']})" for pid, p in c["pairs"].items()) + ".", "",
                "QLCoder's query: " + "; ".join(f"{f} `{q}`" for f, q in c["host"]["queries"].items())
                + f" ({c['host']['how']}).", ""]
        gone, unconfirmed = c["outside_item_3"]["no_database"], c["outside_item_3"]["write_not_confirmed"]
        out += [f"- Outside item 3 (no database, so no setting can alert on it): {x['case']} ({x['variant']})."
                for x in gone]
        out += [f"- Outside item 3 at the operation only (still checked at the patched method): {x['case']} "
                f"({x['variant']}): {x['why']}." for x in unconfirmed]
        out += [""] if gone or unconfirmed else []
        for f, fit in c["fits"].items():
            arms = fit["arms"]
            empty = ("not accepted (the empty slot is no comparator)" if not fit["factoring"] else
                     "accepted (the empty slot is a comparator)" if fit["empty_slot_comparator"] else
                     f"accepted, and the method reads QLCoder's query (the empty slot is no comparator under "
                     f"{slot['reading']})")
            out += [f"### {f}", "", f"Status {fit['status']}; the method reads {arms[METHOD]}, the gated built-in "
                    f"{arms[GATED]}; factoring {empty}.", "",
                    "| Setting (arm) | " + " | ".join(c["pairs"]) + " |", "|---|" + "---|" * len(c["pairs"])]
            out += [f"| {s} ({arms[s]}) | " + " | ".join(fit["completes"][s].values()) + " |" for s in SETTINGS]
            out += [""]
            for x in fit["lost_pairs"]:
                out.append(f"- Pair {x['pair']} {'lost' if x['lost'] else 'possibly lost'}: QLCoder "
                           f"{x['completed_by'][QLCODER]}, gated built-in {x['completed_by'][GATED]}, the method "
                           f"{x['method']}.")
            for x in fit["lost_detections"]:
                if x["level"] == UNSCORED:
                    out.append(f"- The {x['variant']} was {x['where']}: a detection could be lost there.")
                    continue
                found = ", ".join(f"{s} {_symbol(v)}" for s, v in x["detected_by"].items())
                out.append(f"- Detection of {x['case']} ({x['variant']}) {x['where']} "
                           f"{'lost' if x['lost'] else 'possibly lost'}: {found}; the method {_symbol(x['method'])}.")
            if fit["lost_pairs"] or fit["lost_detections"]:
                out.append("")
        out += ["Common repairs (item 2; per fit: the method / QLCoder / gated built-in / built-in rule alone). A "
                "repair counts when the built-in rule alone misses it in both fits, so that removing the stored entry "
                "undoes it:", "", "| Pair | fit1 | fit2 | Repaired in both fits | The built-in rule alone | Counts |",
                "|---|---|---|---|---|---|"]
        out += [f"| {x['pair']} | " + " | ".join(" / ".join(x["per_fit"][f].values()) for f in FITS)
                + f" | {_word(x['repaired'])} | {_alone(x)} | {_word(x['counts'])} |" for x in c["repairs"]]
        out += [""]
    n = r["missing_counts"]
    out += ["## Missing verdicts", "", f"{len(r['missing'])} missing verdict(s) the criterion reads: {n[COULD]} could "
            f"change the decision, {n[CANNOT]} cannot, and {n[UNRESOLVED]} unresolved (their block has more than {CAP} "
            "missing verdicts, or its outcomes depend on such a block's).", ""]
    if r["missing"]:
        out += ["| Relevance | CVE | Fit | Settings (arm) | Case | Level | Terms (status) |",
                "|---|---|---|---|---|---|---|"]
        for m in r["missing"]:
            terms = "; ".join(f"item {t['item']} {t['fit']} {t['case']} ({_word(t['status'])})" for t in m["terms"])
            if "family" in m:
                out.append(f"| {m['relevance']} | {m['cve']} | both | – | family {m['family']} ({m['why']}) | – | "
                           f"{terms} |")
            else:
                out.append(f"| {m['relevance']} | {m['cve']} | {m['fit']} | {', '.join(m['settings'])} ({m['arm']}) | "
                           f"{m['case']} | {m['level']} | {terms} |")
        out += [""]
    replaced = slot["option"] != "factoring"          # reading 5 is the empty slot's (EMPTY_SLOT)
    out += ["## Names and readings", "", *(f"- `{s}`: {n}." for s, n in r["names"].items()),
            "- Fit k is draw k.", "", f"Where D-085's text admits two readings, {r['readings']['decided_by']}'s"
            + (f", except reading 5, which this run replaces with {slot['reading']} (`--empty-slot {slot['option']}`, "
               "under Items)" if replaced else "") + ":", "",
            *(f"{n}. " + ("(Not used here.) " if replaced and n == 5 else "") + x
              for n, x in enumerate(r["readings"]["readings"], 1))]
    return "\n".join(out).rstrip("\n") + "\n"


def _symbol(v: bool | None) -> str:
    return {True: "alerts", False: "quiet", None: "missing"}[v]


def _alone(x: Mapping) -> str:
    """What the built-in rule alone does with a pair: the plain observation, and whether it undoes the repair only
    where there is one."""
    seen = {True: "misses it in both fits", False: "completes it in a fit", None: "undecided"}[x["builtin_misses"]]
    undo = {True: " (undoes the repair)", False: " (does not undo the repair)", None: ""}
    return seen + (undo[x["undone_by_builtin"]] if "undone_by_builtin" in x else "")


# -- command line ---------------------------------------------------------------------------------------------------

def load_scored(paths, records: Sequence[Path], schedule: Path | None, statuses: Sequence[str]) -> list[Target]:
    """The targets of RECORDS as `python -m lwt.stage6_scoring report` loads them: the scorer's own loader
    (`stage6_scoring.report_targets`), so the criterion reads exactly the cohort the report scored."""
    return report_targets(paths, records, statuses, schedule)


def _ids(text: str) -> list[str]:
    return [c.strip() for c in text.split(",") if c.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("records", nargs="+", type=Path, help="JSONL files of draw records and predictions, as for "
                    "`python -m lwt.stage6_scoring report`")
    ap.add_argument("--out", type=Path, required=True, help="a new folder for criterion.json and criterion.md")
    ap.add_argument("--dispositions", type=Path, required=True, help="a JSON object: CVE -> its disposition "
                    f"({', '.join(DISPOSITIONS)})")
    ap.add_argument("--queue", default=",".join(QUEUE), help="the queued CVEs in order, comma-separated (D-085's)")
    ap.add_argument("--reserves", default=",".join(RESERVES), help="the reserves in order (D-085's)")
    ap.add_argument("--schedule", type=Path, help="the scheduled targets, as for the scorer's report")
    ap.add_argument("--statuses", default="accepted", help="label statuses scored, comma-separated")
    ap.add_argument("--twin-rule", choices=("named_edit", "location"), default="named_edit")
    ap.add_argument("--level", choices=sorted(LEVELS), default="method", help="the primary level, for pairs")
    ap.add_argument("--two-hosts", action="store_true", help="records that ran a QLCoder synthesis per fit (the "
                    "six-target replay): do not require both fits to score one query (D-087, reading 9); the output "
                    "says so")
    ap.add_argument("--empty-slot", choices=tuple(EMPTY_SLOT), default="factoring", help="where the empty slot is an "
                    "item-3 comparator: 'factoring' (D-087's reading 5) wherever the factoring was accepted; "
                    "'installed' only where, in addition, the method's ladder selected a slot of its own, not "
                    "QLCoder's query; the output names the reading used")
    args = ap.parse_args(argv)
    if args.out.exists():
        raise SystemExit(f"{args.out} exists: the criterion is written to a new folder and never over an output")
    from lwt.config import REPO_ROOT, LwtPaths
    from lwt.provenance import code_state, file_sha256
    dispositions = json.loads(args.dispositions.read_text())
    queue, reserves = _ids(args.queue), _ids(args.reserves)
    cves = scored_cves(queue, reserves, dispositions)
    targets = load_scored(LwtPaths.from_env(), args.records, args.schedule, args.statuses.split(","))
    body = decide(targets, cves, level=args.level, rule=args.twin_rule, one_host=not args.two_hosts,
                  empty_slot=args.empty_slot)
    body |= {"command": "python -m lwt.fresh_criterion " + " ".join(sys.argv[1:] if argv is None else argv),
             "at": datetime.now().astimezone().isoformat(timespec="seconds"),
             "reserve_rule": {"queue": queue, "reserves": reserves, "dispositions": dispositions, "scored": cves,
                              "method_dependent": {c: d for c, d in dispositions.items() if d not in DISPOSITIONS}},
             "inputs": {str(p): file_sha256(p) for p in [*args.records, args.dispositions,
                                                         *([args.schedule] if args.schedule else [])]},
             "statuses": args.statuses.split(","), "code": code_state(REPO_ROOT)}
    args.out.mkdir(parents=True)
    (args.out / "criterion.json").write_text(json.dumps(body, indent=2) + "\n")
    (args.out / "criterion.md").write_text(render(body))
    print(json.dumps({"decision": body["decision"], "scored": cves, "empty_slot": args.empty_slot,
                      "out": str(args.out)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
