"""Compare our challenge labels with each blind checker's verdicts, and the checkers with each other (D-064).

    python scripts/label_agreement.py [--checkers gpt-6.2-astra,opus-5-5] CVE-2022-4244 [CVE ...]

Each argument names a public manifest, $LWT_DATA_ROOT/data/challenges/<CVE>.public.jsonl: a CVE's challenges, or
another set of them such as CVE-2018-1002200.twins. The challenges are the manifest's, and every count is out of
them: a challenge without a usable label or verdict never agrees.
- Ours: private_evaluation/<CVE>.labels.csv (`escapes` lists the witnesses that escape; `label_cve`, `label_strict`).
- A checker NAME's runs: private_evaluation/<NAME>-blind/<CVE>/<STAMP>/, from scripts/label_review.sh (Codex models)
  or python -m lwt.label_check (opus-5-5). Only the latest run is scored, and only if its own receipt shows success:
  exit.json with exit code 0, or usage.json with the answer accepted. Its answer.json must fit
  prompts/review/labels_blind.schema.json (an answer from before the audit recorded the write it found may leave
  `write` out; the Stage 6 scorer reads the writes). A failed latest run counts as missing, and so does an excluded one
  (excluded.json in its folder, with the reason); earlier runs stay on record. The first gpt-6-astra runs
  (astra-blind/, 12-13 Nov) predate run folders and receipts and are not read.
- A set without a public manifest is reported as "subject unavailable" under coverage, and the other sets are
  compared as usual (review S6-PL-009).
- In every input, an id that appears more than once or that the manifest does not list is rejected, and a manifest
  challenge with no entry is missing. An id the manifest itself lists more than once is ambiguous: it counts once,
  and never agrees.
- A checker's verdict counts only on the program it was given: its receipt must record the digest of the challenge's
  tree as the checker was shown it (`programs`), equal to the current one (lwt.label_check.programs over the
  manifest's sources). Otherwise the verdict is stale: it never agrees, takes no part in adjudication, and the
  challenge needs a fresh check (review S6-PL-006). A receipt from before the digests were recorded uses its latest
  backfill record (scripts/label_programs_backfill.py: from the checker's copy, or inferred from the generation
  record), and is stale throughout without one. Each scored run's digest basis is shown; recorded, copy and inferred
  digests count alike. The same holds for any manifest, a CVE's challenges or its twins.
A checker's labels follow the construction rules: label_cve is vulnerable when `parent` escapes, label_strict when
any witness escapes; a label that rests on an `uncertain` witness is uncertain.

Printed as Markdown: agreement per witness, per label and per challenge (all four agree), for ours against each
checker and for each pair of checkers, where an `uncertain` never agrees; each challenge's verdicts; every coverage
problem; every disagreement or `uncertain` verdict, with the checkers' justifications; and every run's tokens and
time. Exit code 1 when anything disagrees, or coverage is incomplete or ambiguous.
"""

from __future__ import annotations

import argparse
import csv
import itertools
import json
import sys
from collections import Counter
from pathlib import Path

import jsonschema

from lwt.config import LwtPaths
from lwt.harness import codex_usage
from lwt.label_check import BASIS, json_file, programs, receipt, runs_of, shown

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / "private_evaluation"
SCHEMA = json.loads((REPO / "prompts" / "review" / "labels_blind.schema.json").read_text())
_ITEM = SCHEMA["properties"]["challenges"]["items"]
# An answer from before the audit recorded the write it found (S6-LB-001) is read as it was accepted: with `write` left
# out. The checkers themselves must give it (the schema they answer in requires it).
READ_SCHEMA = {**SCHEMA, "properties": {**SCHEMA["properties"], "challenges": {
    **SCHEMA["properties"]["challenges"], "items": {**_ITEM, "required": [k for k in _ITEM["required"] if k != "write"]}}}}
WITNESSES = ("parent", "sibling")
KEYS = (*WITNESSES, "label_cve", "label_strict")
SHORT = {"escapes": "E", "contained": "C", "uncertain": "?", "vulnerable": "V", "target_negative": "N"}


def manifest_ids(cve: str, challenges: Path) -> tuple[list[str], set[str], list[str]]:
    """The manifest's challenge ids, once each; the ids it lists more than once (ambiguous); the problems."""
    lines = (challenges / f"{cve}.public.jsonl").read_text().splitlines()
    counts = Counter(json.loads(line)["challenge_id"] for line in lines if line.strip())
    ambiguous = {i for i, n in counts.items() if n > 1}
    return list(counts), ambiguous, [f"manifest ({cve}): {i} appears {counts[i]} times; ambiguous, it never agrees"
                                     for i in sorted(ambiguous)]


def index(rows: list[tuple[str, dict]], ids: list[str], what: str) -> tuple[dict[str, dict], list[str]]:
    """ROWS by challenge id. An id that appears more than once, or that IDS does not list, is rejected; an id of IDS
    without a row is missing."""
    counts = Counter(cid for cid, _ in rows)
    problems = [f"{what}: {cid} appears {n} times; rejected" for cid, n in counts.items() if n > 1]
    problems += [f"{what}: {cid} is not in the manifest; rejected" for cid in counts if cid not in ids]
    problems += [f"{what}: nothing for {cid}" for cid in ids if cid not in counts]
    return {cid: r for cid, r in rows if counts[cid] == 1 and cid in ids}, problems


def ours(cve: str, root: Path) -> list[tuple[str, dict]]:
    with (root / f"{cve}.labels.csv").open() as f:
        return [(r["challenge_id"], {**{w: "escapes" if w in r["escapes"].split(";") else "contained" for w in WITNESSES},
                                     "label_cve": r["label_cve"], "label_strict": r["label_strict"],
                                     "base": r["base"], "family": r["family"]}) for r in csv.DictReader(f)]


def checker(run: Path | None) -> tuple[list[tuple[str, dict]] | None, str]:
    """The verdict rows of RUN, the latest run, or None and why it counts as missing."""
    if run is None:
        return None, "no run on record"
    ok, outcome = receipt(run)
    if not ok:
        return None, f"latest run {run.name}: {outcome}"
    try:
        answer = json.loads((run / "answer.json").read_text())
    except (OSError, json.JSONDecodeError) as e:
        return None, f"latest run {run.name}: no readable answer ({e})"
    errors = [e.message for e in jsonschema.Draft202012Validator(READ_SCHEMA).iter_errors(answer)]
    if errors:
        return None, f"latest run {run.name}: answer outside the schema ({'; '.join(errors[:3])})"
    rows = []
    for c in answer["challenges"]:
        witnesses = (c["parent"], c["sibling"])
        rows.append((c["challenge_id"], {
            "parent": c["parent"], "sibling": c["sibling"],
            "label_cve": {"escapes": "vulnerable", "contained": "target_negative"}.get(c["parent"], "uncertain"),
            "label_strict": ("vulnerable" if "escapes" in witnesses else
                             "target_negative" if witnesses == ("contained", "contained") else "uncertain"),
            "justification": c["justification"]}))
    return rows, ""


def stale(verdicts: dict[str, dict], seen: dict[str, str | None] | None, current: dict[str, str | None],
          reasons: dict[str, str] | None = None) -> dict[str, str]:
    """Challenge id -> why a checker's verdict is not on that challenge's current program; REASONS are a backfill
    record's for the digests it could not establish."""
    out = {}
    for cid in verdicts:
        if seen is None:
            out[cid] = "the receipt records no program digests (a run from before they were recorded)"
        elif current.get(cid) is None:
            out[cid] = "its current program cannot be read"
        elif seen.get(cid) != current[cid]:
            out[cid] = ("the program changed since the check" if seen.get(cid) else
                        (reasons or {}).get(cid) or (reasons or {}).get("*") or "the receipt records no digest for it")
    return out


def _events(path: Path) -> list[dict]:
    out = []
    for line in (path.read_text(errors="replace").splitlines() if path.is_file() else []):
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out


def usage_row(name: str, cve: str, run: Path, scored: bool) -> list[str]:
    """Tokens and time of one run, from lwt.label_check's receipt or label_review.sh's event stream."""
    ok, outcome = receipt(run)
    if (run / "usage.json").is_file():
        r = json_file(run / "usage.json")
        u, seconds = r["usage"] or {}, r["duration_s"]
        model = f"{r['model']} (served: {', '.join(r['models_seen']) or 'none'})"
    else:
        events = _events(run / "events.jsonl")
        usage = codex_usage([e["usage"] for e in events if e.get("type") == "turn.completed"])
        u = usage and {"input_tokens": usage.input_tokens, "cache_read_tokens": usage.cache_read_tokens,
                       "cache_write_tokens": usage.cache_write_tokens, "output_tokens": usage.output_tokens,
                       "reasoning_tokens": usage.reasoning_tokens, "total_tokens": usage.total_tokens} or {}
        seconds, model = json_file(run / "exit.json").get("duration_s"), json_file(run / "launch.json").get("model", "?")
        outcome = "; ".join([outcome, *((e.get("error") or {}).get("message") or e.get("message") or json.dumps(e)[:200]
                                        for e in events if e.get("type") in ("turn.failed", "error"))])

    def n(key: str) -> str:
        return f"{u[key]:,}" if key in u else "n/a"
    return [name, cve, run.name, model, n("input_tokens"), n("cache_read_tokens"), n("cache_write_tokens"),
            f"{n('output_tokens')} ({n('reasoning_tokens')})", n("total_tokens"),
            f"{seconds / 60:.1f} min" if seconds is not None else "n/a", outcome, "yes" if scored else "no"]


def table(header: list[str], rows: list[list[str]]) -> list[str]:
    return ["| " + " | ".join(header) + " |", "|" + "---|" * len(header), *("| " + " | ".join(r) + " |" for r in rows)]


def main(argv: list[str] | None = None, root: Path = ROOT, challenges: Path | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--checkers", default="gpt-6.2-astra,opus-5-5", help="comma-separated checker names")
    ap.add_argument("cves", nargs="+")
    args = ap.parse_args(argv)
    challenges = challenges or LwtPaths.from_env().data / "data" / "challenges"
    names = args.checkers.split(",")
    sources = ["ours", *names]
    pairs = [("ours", n) for n in names] + list(itertools.combinations(names, 2))
    agree = {p: dict.fromkeys((*KEYS, "all four"), 0) for p in pairs}
    total, per_challenge, coverage, issues, usage, digests = 0, [], [], [], [], []
    for cve in args.cves:
        if not (manifest := challenges / f"{cve}.public.jsonl").is_file():     # review S6-PL-009: the others go on
            coverage.append(f"{cve}: subject unavailable (no public manifest, {manifest}); none of its challenges "
                            "is counted")
            continue
        ids, ambiguous, problems = manifest_ids(cve, challenges)
        coverage += problems
        current = programs(challenges / f"{cve}.public.jsonl")
        v, old = {}, {}
        v["ours"], problems = index(ours(cve, root), ids, f"ours ({cve})")
        coverage += problems
        for n in names:
            runs = runs_of(n, cve, root)
            rows, why = checker(runs[-1] if runs else None)
            if rows is None:
                v[n] = {}
                coverage.append(f"{n} ({cve}): {why}; all {len(ids)} challenges count as missing")
            else:
                v[n], problems = index(rows, ids, f"{n} ({cve}, run {runs[-1].name})")
                coverage += problems
                seen, basis, reasons = shown(runs[-1])
                old[n] = stale(v[n], seen, current, reasons)          # not on the current program: never counted
                digests.append([n, cve, runs[-1].name, BASIS[basis], f"{len(v[n]) - len(old[n])} of {len(ids)}",
                                ", ".join(sorted(old[n])) or "none"])
                for reason in dict.fromkeys(old[n].values()):
                    coverage.append(f"{n} ({cve}, run {runs[-1].name}): stale for "
                                    f"{', '.join(sorted(c for c, r in old[n].items() if r == reason))}: {reason}; "
                                    "a fresh check is required")
                v[n] = {c: r for c, r in v[n].items() if c not in old[n]}
            usage += [usage_row(n, cve, r, rows is not None and r == runs[-1]) for r in runs]
        for cid in ids:
            total += 1
            o = v["ours"].get(cid)
            if cid in ambiguous:                       # the manifest lists it twice: it never agrees (review D064-003)
                per_challenge.append([cve, cid, o["base"] if o else "?", o["family"] if o else "?",
                                      *["ambiguous"] * (len(sources) + 2)])
                continue
            for a, b in pairs:
                if cid in v[a] and cid in v[b]:
                    same = [k for k in KEYS if v[a][cid][k] == v[b][cid][k] != "uncertain"]
                    for k in same:
                        agree[(a, b)][k] += 1
                    agree[(a, b)]["all four"] += len(same) == len(KEYS)
            have = [s for s in sources if cid in v[s]]
            split = [k for k in KEYS if len({v[s][cid][k] for s in have}) > 1
                     or any(v[s][cid][k] == "uncertain" for s in have)]
            per_challenge.append([cve, cid, o["base"] if o else "?", o["family"] if o else "?",
                                  f"{SHORT[o['label_cve']]} {SHORT[o['label_strict']]}" if o else "none",
                                  *(f"{SHORT[v[s][cid]['parent']]} {SHORT[v[s][cid]['sibling']]}" if cid in v[s]
                                    else "stale" if cid in old.get(s, {}) else "none" for s in sources),
                                  "no" if split or len(have) < len(sources) else "yes"])
            if split:
                issues.append(f"- {cid} ({cve}, {o['base'] if o else '?'} base, {o['family'] if o else '?'}): "
                              + "; ".join(f"{k}: " + ", ".join(f"{s} {v[s][cid][k]}" for s in have) for k in split))
                issues += [f"  - {s}: {v[s][cid]['justification']}" for s in have if s != "ours"]

    out = [f"## Agreement ({', '.join(args.cves)}; {total} challenges in the public manifest)", "",
           *table(["Comparison", *KEYS, "all four"],
                  [[f"{a} vs {b}", *(f"{agree[(a, b)][k]}/{total}" for k in (*KEYS, "all four"))] for a, b in pairs]),
           "", "A missing, rejected, stale or `uncertain` verdict never agrees. Checker labels follow from their "
           "witness verdicts. Each checker's latest run is scored, only with its own successful receipt, and only on "
           "the programs that receipt says it was shown.", "",
           "## Verdicts per challenge", "",
           "Witnesses as parent and sibling: E escapes, C contained, ? uncertain. Our labels as label_cve and "
           "label_strict: V vulnerable, N target_negative.", "",
           *table(["CVE", "Challenge", "Base", "Family", "Our labels", *sources, "All agree"], per_challenge), "",
           "## Coverage", "",
           *([f"- {c}" for c in coverage] or ["Complete: each input has exactly one entry for every manifest challenge, "
                                              "and every checker's latest run succeeded on the current programs."]),
           "",
           "## Program digests", "",
           "The basis of each scored run's program digests; a verdict counts only on the current program.", "",
           *table(["Checker", "Set", "Run", "Digest basis", "Verdicts on the current program", "Stale"], digests), "",
           "## Disagreements and uncertain verdicts", "", *(issues or ["None."]), "",
           "## Tokens and time", "",
           "Every run on record. Input excludes cache reads and writes; output includes reasoning (in brackets).", "",
           *table(["Checker", "CVE", "Run", "Model", "Input", "Cache read", "Cache write", "Output (reasoning)",
                   "Total", "Wall time", "Outcome", "Scored"], usage)]
    print("\n".join(out))
    return 1 if coverage or issues else 0


if __name__ == "__main__":
    sys.exit(main())
