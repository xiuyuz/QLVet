# Condition R runs (Stage 4)

Each `<run_id>.csv` is written by `python -m lwt.refine_run` (D-034, D-036).
It holds the final families' predictions for the seed query and for R's
final query, side by side. The run's full record (candidates, disagreement,
selected examples, rounds and why each revision was admitted or not) is
`$LWT_DATA_ROOT/runs/<run_id>/r_summary.json`.

| Column | Meaning |
|---|---|
| `challenge_id`, `base`, `family`, `escapes`, `label_cve`, `label_strict`, `label_status` | From the private labels; pending review |
| `seed`, `final` | Flagged under QLCoder's patched-method rule (Protocol A), for the seed and for R's final query |
| `seed_with_sink`, `final_with_sink` | The same with the write method also counted (zip4j) |

Labels are pending, so these are development records, not accuracy results.

## Runs
- `r-CVE-2018-1002200-claude-sonnet-5-5-20261112-045919`: the first pilot,
  run under the stricter probe rule that D-036 replaced.
  - Both revisions fixed the developmental counterexample (T03, fixed base),
    but were rejected for the T03 probe, which the seed already failed.
  - Its final query is the seed, so its two columns are identical.
- `r-CVE-2018-1002200-claude-sonnet-5-5-20261112-053223`: the rerun under
  D-036 (Sonnet, plexus-archiver).
  - **Selection by disagreement.** An alternative disagreed with the seed
    on both T03 variants (p(1−p) = 0.25 each), so both were selected. Both
    were counterexamples: constructed safe, flagged by the seed.
  - **Round 1 admitted.** The revision is silent on both T03 variants and on
    the T03 probe, which the seed flagged. It keeps the reference pair and
    every other probe.
  - **Final families: no change.** These were never shown to the agent.
    - T04, the same protection in a helper method, is still flagged.
    - T02, the reference check moved to a private method, is still flagged.
    - T08, a check whose result is ignored, is still missed.

    Refinement fixed the developmental form of the protection, not the
    protection in other forms. This is one pilot, with pending labels.
- `r-CVE-2018-1002202-claude-sonnet-5-5-20261112-060256` (Sonnet, zip4j).
  - **Selection.** The alternatives did not disagree on any developmental
    challenge, so the examples are the first two by id (D-034). One was
    T03 on the fixed base, a counterexample. The other was T01 on the
    vulnerable base, already correct.
  - **Round 1 admitted.** The revision fixed the counterexample and the FIX
    probe, both of which the seed flagged. It still flags the T03 probe, as
    the seed did; that is allowed under no-regression.
  - **Final families** (patched-method rule; labels pending):
    - STRICT, the separator check constructed to be safe, turned silent on
      both bases.
    - T05, the separator-less check, turned silent. That agrees with
      `label_cve` and not with `label_strict`.
    - T07, a look-alike check on a different file, also turned silent,
      although both labels say vulnerable. The new barrier accepts a
      containment check without requiring that the checked path be the
      written one: it over-generalizes.
    - T04, T02, T06, T08 and T09 are unchanged.
  - Under the sink rule every final challenge stays flagged, because the
    write method's alert is untouched. The same holds for the "fixed"
    counterexample, T03 on the fixed base: it is silent in the patched
    method but still has 6 alerts at `getOutputStream`. The fix is
    patch-local (review S4-005; R decides by QLCoder's rule, D-037).

These three runs predate the Stage 4 review fixes (D-037).
- Their records lack `with_sink` and provenance.
- Both admitted revisions also pass the stricter probe rule.
- Their seeds were byte-identical to the frozen inputs.
