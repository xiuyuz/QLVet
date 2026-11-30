# Extracted components (Stage 4; handoff §11.2)

Each component is extracted by `python -m lwt.components` from a
QLCoder-accepted query. The full record is
`$LWT_DATA_ROOT/runs/<run_id>/extract_summary.json`.

## `x-CVE-2018-1002200-claude-sonnet-5-5-20261112-062957`
- **Seed:** Sonnet 5.5's accepted query for plexus-archiver.
- **Accepted** on all three checks:
  - the integrated query imports `ContainmentGuard` and calls
    `isContainmentGuarded`;
  - its predictions equal the original's on all 11 cases: the reference
    pair, the three probes and the six developmental challenges;
  - removing the component, as a `none()` stub, changes 4 cases. The fixed
    reference, the FIX probe, and T00 and T01 on the fixed base become
    flagged, so the component is what keeps the query silent on fixed code.
- **What the component says.** An access is guarded if it comes after a
  canonical-path `String.startsWith` check, *by line number*, on the same
  variable in the same method. There is no control-flow requirement and no
  separator check. That explains this query's Gate B pattern:
  - it misses T08, where the check's result is ignored;
  - it accepts T05, which has no separator;
  - it flags the protection in another form, such as T03 and T04.

  Extraction makes a query's protection model explicit and checkable, which
  is the premise of the evidence-backed memory in Stage 5.
