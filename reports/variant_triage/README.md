# Which CVEs can get a variant test? (triage, 2026-11-12)

**Question.** The variant test rewrites a CVE's real code in labelled ways
(`docs/CHALLENGES.md`). So far it exists for 2 CVEs (plexus-archiver and
zip4j). Which other CVEs can the same rewrite families and the same two attack
witnesses (`../x`, and `../<dest>-evil/x`) be applied to faithfully?

**How.** Three read-only agents each read a third of the CVEs: the
vulnerable and fixed source trees, the CVE diff and upstream's fix methods.
Nothing was built or run. They covered the 38 other replication CVEs and the
3 course-holdout CVEs (CVE-2020-35460, CVE-2022-26049 and CVE-2025-0851).
Per-CVE notes are in `triage_A.md`, `triage_B.md` and `triage_C.md`.

These are agent recommendations, to be confirmed when each subject
specification is written.

**Result (41 CVEs).**

| | CVEs | Count |
|---|---|---|
| Fits as is | CVE-2022-4244 (plexus-utils), CVE-2020-8570 (Kubernetes Java client), CVE-2023-45277 and CVE-2023-45278 (Yamcs; one spec, shared databases), CVE-2025-46096 (Solon); holdout: CVE-2020-35460 (mpxj), CVE-2022-26049 (goomph) | 7 (2 holdout) |
| Fits with caveats or tool changes | CVE-2018-1002201 (zt-zip), CVE-2018-17297 (hutool), CVE-2020-17519 (Flink; large), CVE-2022-26884 (DolphinScheduler), CVE-2022-31194 (DSpace), CVE-2022-36007 (Venice), CVE-2023-41044 (Graylog), CVE-2025-53622 (DSpace); check-form tests only (a predicate or validator with no file operation): CVE-2022-23082 (CureKit), CVE-2022-23457 (ESAPI) | 10 |
| Does not fit | 24, including the holdout CVE-2025-0851 | 24 |

With the 2 existing subjects, up to 17 of the 40 replication CVEs could get
a variant test, plus 2 of the 3 course-holdout CVEs.

**Why the rest do not fit.**
- Separator or decoding quirks, several of them Windows-only.
- Fixes that are string validators or blacklists rather than a check on the
  resolved path.
- URL or authentication filters with no file operation.
- Symlink following.
- A bug inside a normalization library.
- Fixes spread over many methods.

**Tool changes the caveats need** (`src/lwt/challenges.py`):
- anchors, renames and matching scoped to a class or overload;
- a static or value-returning form for the "moved into a private method"
  family;
- a reference check that spans two files when the fix lives in a helper;
- a per-subject CVE witness for partial-path CVEs, whose own attack is the
  sibling witness;
- oracle fixtures for read and delete sinks; the current fixtures cover
  extraction (writes).

**Data problems found on the way.**
- CVE-2022-34662: the benchmark pair contains no security change. Checked by
  hand and reported separately in the replication.
- CVE-2021-29425: only test methods are annotated as fix methods (already
  known).
- CVE-2022-4244 is a near-clone of CVE-2018-1002200's `extractFile`, so keep
  the two in one group when splitting.
- CVE-2023-37460's vulnerable tree already contains the later fix for
  CVE-2018-1002200. That makes it a real-world negative for that CVE's
  queries rather than a variant subject.
