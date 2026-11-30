"""Generate the one-edit twins (lwt.challenges.plan_twins) of a subject and build their databases.

    python scripts/prepare_twins.py CVE-2018-1002200 [CVE ...]

The spec comes from lwt.challenges.spec_for (SUBJECTS for development subjects, private_evaluation/specs/<CVE>.py
for held-out targets). The subject's challenge records (data/challenges/<CVE>.{public,dbs}.jsonl,
private_evaluation/<CVE>.labels.csv) stay as they are; the twins get records of their own, as
scripts/prepare_challenges.py writes the challenges':
- data/challenges/<CVE>.twins.public.jsonl, the public manifest; no twin id may be a challenge id;
- private_evaluation/<CVE>.twins.labels.candidates.csv, the labels of the families' construction rules (pending),
  then private_evaluation/<CVE>.twins.labels.csv, where a row keeps its review decision only if its program and
  label are unchanged: before any tree is replaced, each reviewed row is given the program its database was built
  from (record_reviewed_programs), and the previous twin database manifest is then removed (keep_reviewed);
- its own marker data/challenges/<CVE>.twins.preparing (prepare_challenges.py has <CVE>.preparing) exists from
  before the first tree is replaced until the twin database manifest is published, so the records are refused
  meanwhile (lwt.challenges.require_published checks both); a run does not start while the challenges' marker exists
  or a live twin writer holds its own, replaces an interrupted run's (its process gone) in one atomic write, so a
  restart recovers (lwt.challenges.claim_preparation; review S6-PL-014), and removes only its own;
- data/challenges/<CVE>.twins.dbs.jsonl, published whole: each twin's program and compile verdict (judge_compiles,
  the inherited-error rule; "new" and "failed" twins get no database, a twin that cannot be written is recorded),
  its database (CodeQLRunner with its base's reference recipe, explicit threads and RAM, the machine-wide slots), the
  jars its extraction used, the artifacts its scored files import from (scored_providers, which the scorer's
  pair_jar_drift compares), and its drift from its base's reference database.
No model is called.
"""

from __future__ import annotations

import json
from datetime import datetime
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from prepare_challenges import fetch_jars, providers, reference_recipe, resumable

from lwt.challenges import (CompilerFailure, database_programs, extractor_jars, generate, jar_drift, judge_compiles,
                            keep_reviewed, plan_twins, preparing, publish, record_reviewed_programs, claim_preparation,
                            scored_files, spec_for, write_records)
from lwt.codeql_runner import CodeQLError, CodeQLRunner, DbSpec
from lwt.config import REPO_ROOT, LwtPaths
from lwt.process import stop_on_signals
from lwt.stage6_labels import RESUMABLE
from lwt.provenance import tree_digest


def build(runner: CodeQLRunner, row: dict, verdict: dict, reference: tuple[dict, list[str]], mine: list[str],
          recipe: dict) -> dict:
    """ROW's database record: none for a twin javac rejects with new errors or cannot judge, else its database, built
    with RECIPE (its base's reference recipe), the jars its extraction used and the artifacts its scored files import
    from (MINE), against REFERENCE (its base's reference database's jars and scored providers), as
    scripts/prepare_challenges.py records them."""
    out = {"challenge_id": row["challenge_id"], "db": None, "db_key": None, "program": row["program"],
           "compile": verdict}
    if verdict["status"] in ("new", "failed"):        # not a valid program: no database, never a prediction
        why = verdict.get("error") or "does not compile: " + "; ".join(verdict["new"] + verdict["missing"])
        return {**out, "error_kind": "build", "error": why[:300]}
    try:
        db = runner.create_db(Path(row["source"]), DbSpec(source_digest=row["program"],
                                                           variant_digest=row["challenge_id"], build_recipe=recipe))
    except CodeQLError as e:
        return {**out, "error_kind": e.kind.value, "error": str(e)[:300]}
    used = extractor_jars(db.path)
    drift = jar_drift(reference[0], used)
    return {**out, "db": str(db.database), "db_key": db.key, "deps": db.meta.get("dependency_resolution"),
            "error_kind": None, "jars": used, "scored_providers": mine, "jar_drift": drift,
            "drift_touches_scored_code": sorted(set(drift) & {*mine, *reference[1]})}


def main(cves: list[str]) -> int:
    paths = LwtPaths.from_env()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql", threads=4, ram_mb=8192)
    jar_index = runner.codeql_home / "java" / "jar-index.gz"
    root = paths.data / "data" / "challenges"
    private = REPO_ROOT / "private_evaluation"
    for cve in cves:
        spec = spec_for(cve, private)
        twins = plan_twins(spec)
        main_ids = {json.loads(line)["challenge_id"] for line in (root / f"{cve}.public.jsonl").read_text().splitlines()
                    if line.strip()} if (root / f"{cve}.public.jsonl").exists() else set()
        if shared := main_ids & {c.challenge_id for c in twins}:      # the two record sets never share an id
            raise SystemExit(f"{cve}: twin ids already in the challenge records: {sorted(shared)}")
        dbs_path = root / f"{cve}.twins.dbs.jsonl"
        claim_preparation(root, cve, "twins")         # the marker first: readers are refused from here on
        given = record_reviewed_programs(private / f"{cve}.twins.labels.csv", database_programs(dbs_path))
        dbs_path.unlink(missing_ok=True)              # never pair regenerated twins with the old databases
        subject_root = paths.data / "data" / "subjects" / "src" / cve
        failed: list[dict] = []
        rows = generate(spec, subject_root, root, failures=failed, challenges=twins)
        for r in rows:
            r["program"] = tree_digest(Path(r["source"]), symlinks="record")
        write_records(rows + failed, root / f"{cve}.twins.public.jsonl", private / f"{cve}.twins.labels.candidates.csv")
        kept, pending = keep_reviewed(private / f"{cve}.twins.labels.candidates.csv", private / f"{cve}.twins.labels.csv")
        print(f"{cve}: {len(rows)} twins written, {len(failed)} could not be; twin labels: {kept} keep their review "
              f"decision, {pending} pending ({given} reviewed programs recorded from the databases)", flush=True)
        jars = fetch_jars(spec.compile_deps, paths.data / "data" / "compile-deps" / cve)
        try:
            verdicts = judge_compiles(spec, subject_root, rows, jars, paths.data / "data" / "challenges-compiled")
        except CompilerFailure as e:                  # the base itself: every twin keeps this status
            verdicts = {r["challenge_id"]: {"status": "failed", "error": f"the base: {e}"} for r in rows}
        manifest = json.loads((paths.data / "data" / "subjects" / "manifests" / f"{cve}.json").read_text())
        ref_files = {spec.file, *(m.split("::")[0] for m in spec.sink_methods),
                     *([spec.operation.file] if spec.operation else [])}
        reference = (extractor_jars(Path(manifest["fixed_db"]).parent),        # every twin is on the fixed base
                     providers(subject_root / "fixed", ref_files, jar_index))
        recipe = reference_recipe(manifest, "fixed")
        with ThreadPoolExecutor(4) as pool:
            built = list(pool.map(lambda r: build(runner, r, verdicts[r["challenge_id"]], reference, providers(
                Path(r["source"]), scored_files(r, spec.operation), jar_index), recipe), rows))
        built += [{"challenge_id": f["challenge_id"], "db": None, "db_key": None, "error_kind": "generation",
                   "error": f["error"][:300], "compile": None} for f in failed]
        published = datetime.now().astimezone().isoformat(timespec="seconds")   # when the rows became ready
        publish(dbs_path, "".join(json.dumps({**b, "published": published}) + "\n" for b in built))
        preparing(root, cve, "twins").unlink()        # trees, manifests and labels now agree; the other writer's
                                                      # marker, if any, stays
        for b in built:
            print(f"{cve} {b['challenge_id']}: {b['error_kind'] or 'db ok'} (javac: "
                  f"{(b['compile'] or {}).get('status')}; jar drift touching the scored code: "
                  f"{b.get('drift_touches_scored_code') or 'none'})", flush=True)
    return 0


def cli(argv: list[str] | None = None) -> int:
    """The command line. The operator's stop (SIGTERM, SIGINT; a stopped label chain sends it) stops the CodeQL
    processes this run started, which run in their own sessions, and waits for them before the run exits with its
    marker left for the restart to take back (lwt.process.stop_on_signals; review S6-PL-014). A failure that leaves
    the run resumable (prepare_challenges.resumable: the machine's storage, a failed download; review S6-007) exits
    RESUMABLE (75) with the marker left in place, so the label chain records the step as stopped; any other raises
    (exit 1)."""
    stop_on_signals()
    try:
        return main(sys.argv[1:] if argv is None else argv)
    except Exception as e:
        if (why := resumable(e)) is None:
            raise
        print(f"{Path(__file__).name}: {why}; resumable (exit {RESUMABLE})", file=sys.stderr)
        return RESUMABLE


if __name__ == "__main__":
    sys.exit(cli())
