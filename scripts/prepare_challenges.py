"""Generate the zip-slip challenges of a subject and build their databases.

    python scripts/prepare_challenges.py CVE-2018-1002200 [CVE ...]

For each subject (its spec from lwt.challenges.spec_for: SUBJECTS for development
subjects, private_evaluation/specs/<CVE>.py for held-out targets; its sources
from prepare_subject.py):
- write every challenge's source tree under $LWT_DATA_ROOT/data/challenges/<id>/src;
- first, give each reviewed label that names no program the digest its database
  was built from (record_reviewed_programs), before any tree is replaced;
- write the public manifest data/challenges/<CVE>.public.jsonl (ids, sources,
  target methods; no labels) and the candidate labels
  private_evaluation/<CVE>.labels.candidates.csv (pending), then update the
  reviewed labels private_evaluation/<CVE>.labels.csv: a row keeps its review
  decision only if its program and label are unchanged (keep_reviewed). A
  challenge that cannot be written is recorded with its error, and the others
  are still prepared (review TP-007);
- compile each challenge's module sources against the spec's compile dependencies,
  and judge one that javac rejects by the inherited-error rule
  (lwt.challenges.judge_compiles): "inherited" or "unverified" variants are built,
  "new" and "failed" ones are not, and every verdict is recorded;
- build each challenge's database with its base's reference recipe
  (`reference_recipe`: buildless, so sources with inherited errors extract too),
  keyed by its own source digest and challenge id (handoff §8: a transformed
  program gets its own database), and record build failures instead of dropping
  them silently;
- record the classpath each database's extraction accepted, the artifacts that
  provide what its scored files import, how its jars differ from its base's
  reference database (the unchanged T00 first), and which differences touch
  the scored code (review TP-005);
- publish <CVE>.dbs.jsonl, one row per planned challenge, each file whole. A
  marker, data/challenges/<CVE>.preparing, exists from before the first tree is
  replaced until that manifest is published; while it exists the records are
  refused (lwt.challenges.require_published; review TP-007). A run does not
  start while a live writer holds it, and replaces an interrupted run's (its
  process gone) in one atomic write (lwt.challenges.claim_preparation; S6-PL-014).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
import re
import shutil
import subprocess
import sys
import urllib.error
from pathlib import Path

from lwt.challenges import (CompilerFailure, database_programs, extractor_jars, generate, imported_names, jar_drift,
                            judge_compiles, keep_reviewed, package_providers, plan, preparing, publish,
                            claim_preparation, record_reviewed_programs, scored_files, spec_for, write_records)
from lwt.codeql_runner import CodeQLError, CodeQLRunner, DbSpec
from lwt.config import MAVEN_CENTRAL, REPO_ROOT, LwtPaths, maven_central
from lwt.process import stop_on_signals
from lwt.stage6_labels import RESUMABLE
from lwt.provenance import tree_digest

RECIPE = {"dependency_network": "maven-central", "runner": "host"}   # as scripts/prepare_subject.py
CENTRAL = MAVEN_CENTRAL      # the default; $LWT_MAVEN_CENTRAL names a mirror with Central's layout (lwt.config)


class ChecksumMismatch(RuntimeError):
    """A jar that matches neither Maven Central's SHA-1 nor its MD5, even downloaded afresh: Central's own fault for
    that version, which no retry mends (amendment 1)."""

    def __init__(self, coordinate: str):
        super().__init__(f"{coordinate}: Maven Central's checksums do not match its jar")
        self.coordinate = coordinate


def _download(url: str, jar: Path) -> None:
    """URL into JAR, whole or not at all: curl writes a temporary file beside it, which is renamed only once complete,
    so a partial download is never cached (amendment 1)."""
    part = jar.with_name(jar.name + ".part")
    try:
        subprocess.run(["curl", "-sfL", "-o", str(part), url], check=True)
        part.replace(jar)
    finally:
        part.unlink(missing_ok=True)


def _checksum(url: str, size: int) -> str | None:
    """The first token of SIZE ASCII hex digits in the checksum file at URL, lower-cased (Central serves some
    upper-case, or followed by the file's name), or None when it has none. Its bytes are searched, never decoded, so a
    file in another encoding simply has no token (review S6-A1-002)."""
    data = subprocess.run(["curl", "-sfL", url], check=True, capture_output=True).stdout
    found = re.search(rb"\b[0-9a-fA-F]{%d}\b" % size, data)
    return found.group(0).decode("ascii").lower() if found else None


def _digest(jar: Path, name: str) -> str:
    return hashlib.new(name, jar.read_bytes(), usedforsecurity=False).hexdigest()


def fetch_jars(coordinates: tuple[str, ...], dest: Path) -> list[Path]:
    """Compile-only dependency jars from Maven Central, checked against Central's SHA-1. They are read
    by javac, never executed (running Maven on a subject's POM was refused; handoff §8). A jar that does not match
    is downloaded once more; if its SHA-1 still disagrees, or Central's SHA-1 file holds none, Central's MD5 must
    match, a cached jar being compared afresh once too (review S6-A1-003). Otherwise the jar is removed and
    ChecksumMismatch raised (amendment 1). Central is $LWT_MAVEN_CENTRAL when it is set, a mirror with Central's
    layout, from which the checksums come too (lwt.config.maven_central; D-075)."""
    dest.mkdir(parents=True, exist_ok=True)
    jars, base = [], maven_central(CENTRAL)
    for coord in coordinates:
        group, artifact, version = coord.split(":")
        name = f"{artifact}-{version}.jar"
        url = f"{base}/{group.replace('.', '/')}/{artifact}/{version}/{name}"
        jar = dest / name
        if not jar.exists():
            _download(url, jar)
        sha1, again = _checksum(url + ".sha1", 40), False
        if sha1 and _digest(jar, "sha1") != sha1:
            _download(url, jar)                                 # once more, afresh
            again = True
        if not (sha1 and _digest(jar, "sha1") == sha1):         # still no match, or no SHA-1: Central's MD5 decides
            md5 = _checksum(url + ".md5", 32)
            if md5 and _digest(jar, "md5") != md5 and not again:
                _download(url, jar)                             # a copy never compared afresh: once more
            if not (md5 and _digest(jar, "md5") == md5):
                jar.unlink()
                raise ChecksumMismatch(coord)
        jars.append(jar)
    return jars


def reference_recipe(manifest: dict, base: str) -> dict:
    """The recipe BASE's reference database was built with (its LWT_DB.json), with which each variant of that base is
    built: RECIPE, or RECIPE with "unresolved_ok" for a subject prepared with --unresolved-ok because its own
    repositories cannot resolve its Maven build (D-056; QTIWorks, D-085). Every subject with challenges before it was
    built with RECIPE, so their variants' recipes and database keys are unchanged."""
    return json.loads((Path(manifest[f"{base}_db"]).parent / "LWT_DB.json").read_text())["spec"]["build_recipe"]


def providers(tree: Path, files: set[str], jar_index: Path) -> list[str]:
    """The artifacts CodeQL's jar index offers for what FILES of TREE import."""
    names = set().union(*(imported_names((tree / f).read_text()) for f in files if (tree / f).is_file()))
    return sorted(package_providers(names, jar_index))


def main(cves: list[str]) -> int:
    paths = LwtPaths.from_env()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    jar_index = runner.codeql_home / "java" / "jar-index.gz"
    root = paths.data / "data" / "challenges"
    private = REPO_ROOT / "private_evaluation"
    for cve in cves:
        spec = spec_for(cve, private)
        dbs_path = root / f"{cve}.dbs.jsonl"
        claim_preparation(root, cve, "challenges")    # refused while a live writer holds it (review S6-PL-014)
        given = record_reviewed_programs(private / f"{cve}.labels.csv", database_programs(dbs_path))
        planned = {c.challenge_id for c in plan(spec)}
        old_manifest = root / f"{cve}.public.jsonl"
        if old_manifest.exists():                              # challenges no longer planned must not linger
            for line in old_manifest.read_text().splitlines():
                cid = json.loads(line)["challenge_id"]
                if cid not in planned:
                    shutil.rmtree(root / cid, ignore_errors=True)
        subject_root = paths.data / "data" / "subjects" / "src" / cve
        failed: list[dict] = []
        rows = generate(spec, subject_root, root, failures=failed)
        for r in rows:
            r["program"] = tree_digest(Path(r["source"]), symlinks="record")
        write_records(rows + failed, old_manifest, private / f"{cve}.labels.candidates.csv")
        kept, pending = keep_reviewed(private / f"{cve}.labels.candidates.csv", private / f"{cve}.labels.csv")
        print(f"{cve}: {len(rows)} challenges written, {len(failed)} could not be; labels: {kept} keep their review "
              f"decision, {pending} pending ({given} reviewed programs recorded from the databases)", flush=True)
        jars = fetch_jars(spec.compile_deps, paths.data / "data" / "compile-deps" / cve)
        try:
            verdicts = judge_compiles(spec, subject_root, rows, jars, paths.data / "data" / "challenges-compiled")
        except CompilerFailure as e:                           # the base itself: every challenge keeps this status
            verdicts = {r["challenge_id"]: {"status": "failed", "error": f"the base: {e}"} for r in rows}
        manifest = json.loads((paths.data / "data" / "subjects" / "manifests" / f"{cve}.json").read_text())
        reference = {}
        for base in ("vulnerable", "fixed"):
            ref_files = {spec.file, *(m.split("::")[0] for m in spec.sink_methods), *([spec.operation.file]
                                                                                    if spec.operation else [])}
            reference[base] = (extractor_jars(Path(manifest[f"{base}_db"]).parent),
                               providers(subject_root / base, ref_files, jar_index))
        built = [{"challenge_id": f["challenge_id"], "db": None, "db_key": None, "error_kind": "generation",
                  "error": f["error"][:300], "compile": None} for f in failed]
        for r in rows:
            src, verdict = Path(r["source"]), verdicts[r["challenge_id"]]
            row = {"challenge_id": r["challenge_id"], "db": None, "db_key": None, "program": r["program"],
                   "compile": verdict}
            if verdict["status"] in ("new", "failed"):   # not a valid program: no database, never a prediction (S3-001)
                why = verdict.get("error") or "does not compile: " + "; ".join(verdict["new"] + verdict["missing"])
                built.append({**row, "error_kind": "build", "error": why[:300]})
                print(f"{cve} {r['challenge_id']}: no database (javac: {verdict['status']})", flush=True)
                continue
            try:
                db = runner.create_db(src, DbSpec(source_digest=r["program"], variant_digest=r["challenge_id"],
                                                  build_recipe=reference_recipe(manifest, r["base"])))
            except CodeQLError as e:
                built.append({**row, "error_kind": e.kind.value, "error": str(e)[:300]})
                print(f"{cve} {r['challenge_id']}: {e.kind.value} (javac: {verdict['status']})", flush=True)
                continue
            used = extractor_jars(db.path)
            ref_jars, ref_providers = reference[r["base"]]
            mine = providers(src, scored_files(r, spec.operation), jar_index)
            drift = jar_drift(ref_jars, used)
            built.append({**row, "db": str(db.database), "db_key": db.key, "deps": db.meta.get("dependency_resolution"),
                          "error_kind": None, "jars": used, "scored_providers": mine, "jar_drift": drift,
                          "drift_touches_scored_code": sorted(set(drift) & {*mine, *ref_providers})})
            print(f"{cve} {r['challenge_id']}: db ok (javac: {verdict['status']})", flush=True)
            if drift:                                    # the unchanged T00 against its reference first of all
                print(f"{cve} {r['challenge_id']} ({r['family']}, {r['base']}): its extraction's jars differ from the "
                      f"reference database's: {drift}; touching the scored code: {built[-1]['drift_touches_scored_code']}",
                      flush=True)
        published = datetime.now().astimezone().isoformat(timespec="seconds")   # when the rows became ready
        publish(dbs_path, "".join(json.dumps({**b, "published": published}) + "\n" for b in built))
        preparing(root, cve).unlink()                          # trees, manifests and labels now agree
        print(f"{cve}: {len(built)} challenges, {sum(b['error_kind'] is None for b in built)} databases, "
              f"{sum(bool(b.get('jar_drift')) for b in built)} with other jars than their reference", flush=True)
    return 0


def resumable(e: BaseException) -> str | None:
    """Why E, which stopped a preparation run, leaves it resumable, or None when it does not (review S6-007):
    - the machine's storage failed (a full disk, an I/O error; javac's own words included, as the label builder's
      storage_failure reads it);
    - a download failed: the network or the server, e.g. Maven Central's HTTP 429 of D-075. Either a compile
      dependency (`fetch_jars`' curl; the label builder fetched the installed spec's coordinates before, so the spec
      is not at fault; the reason names no coordinate, which is the spec's), or the Maven distribution a subject's
      wrapper needs, from the mirror (urllib, in lwt.codeql_runner.install_wrapper_distribution)."""
    from stage6_label_builder import storage_failure
    if storage_failure(e):
        return f"the machine's storage failed: {e}"
    if isinstance(e, subprocess.CalledProcessError) and e.cmd[0] == "curl":
        return f"a compile dependency could not be downloaded (curl exited {e.returncode})"
    if isinstance(e, (urllib.error.URLError, TimeoutError)):
        return f"a download from the Maven mirror failed ({type(e).__name__}: {e})"
    return None


def cli(argv: list[str] | None = None) -> int:
    """The command line. The operator's stop (SIGTERM, SIGINT; a stopped label chain sends it) stops the CodeQL
    processes this run started, which run in their own sessions, and waits for them before the run exits with its
    marker left for the restart to take back (lwt.process.stop_on_signals; review S6-PL-014). A failure that leaves
    the run resumable (`resumable`: the machine's storage, a failed download) exits RESUMABLE (75) with the marker
    left in place, so the label chain records the step as stopped; any other raises (exit 1)."""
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
