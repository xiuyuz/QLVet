"""Prepare benchmark subjects: sources, fix diff, CodeQL databases, condition S.

    python scripts/prepare_subject.py [--sources-only] [--db-timeout=SECONDS] [--unresolved-ok] [--no-subjects-csv] CVE-2018-1002200 [CVE ...]

For each CVE (from upstream's data/project_info.csv, as upstream defines it):
- clone the repository once (partial clone) under $LWT_DATA_ROOT/data/subjects/repos;
- export the buggy commit and the *latest* fix commit by committer time
  (upstream get_cve_repos.py) as plain source trees;
- write the whole-tree `git diff buggy fix` (fix.diff), and the CVE diff
  (fix.cve.diff): the same diff limited to the Java files the CVE's fix
  commits change, which is what QLCoder is given (D-041);
- build both databases with the CodeQL runner (buildless, Maven Central for
  dependencies; cached by source digest);
- run condition S: the bundle's standard CWE-22 queries (TaintedPath, ZipSlip);
- write data/subjects/manifests/<CVE>.json and update reports/subjects.csv.

`--sources-only` stops after the diff: no CodeQL, no manifest (a later full run
reuses the clone, trees and diff). `--db-timeout` raises the limit on each database build (default
1800 s): buildless extraction downloads dependencies while indexing, and large projects need longer (D-049).
`--no-subjects-csv` writes only the named subjects' manifests: it leaves reports/subjects.csv, and so every other
subject's manifest, unrewritten (D-075). `--unresolved-ok` keeps a Maven database whose build resolves no dependency at all (its own repositories are
unreachable), as a failed Gradle build is kept; the failed status is recorded in the manifest and subjects.csv
(D-056). The recipe, and so the database key, says so.
"""

from __future__ import annotations

import csv
import json
from datetime import datetime
import subprocess
import sys
from pathlib import Path

from lwt.codeql_runner import CodeQLRunner, DbSpec, dependency_resolution_stats
from lwt.config import REPO_ROOT, LwtPaths, benchmark_rows
from lwt.provenance import tree_digest

RECIPE = {"dependency_network": "maven-central", "runner": "host"}
S_QUERIES = ("TaintedPath.ql", "ZipSlip.ql")


def git(repo: Path, *args: str) -> str:
    # Some sources are not UTF-8 (CVE-2011-4367, CVE-2021-29425). Upstream decodes strictly and would stop;
    # undecodable bytes become U+FFFD so the diff stays valid UTF-8 for upstream's reader.
    out = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout
    return out.decode("utf-8", errors="replace").strip()


def cve_diff(repo: Path, buggy: str, fix: str, fixes: list[str]) -> str:
    """The buggy-to-fix diff limited to the Java files the CVE's fix commits change (D-041).

    The paper gave QLCoder patch diffs "manually filtered ... to be only related to the given CVE", with non-Java
    files removed (§3.3), but did not release them. The files the fix commits touch are a reproducible stand-in.
    """
    files = sorted({f for c in fixes for f in git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r",
                                                   f"{c}^", c).split("\n") if f.endswith(".java")})
    if not files:
        raise ValueError("the fix commits change no Java file")
    return git(repo, "diff", buggy, fix, "--", *files) + "\n"


def project_row(cve: str) -> dict:
    """CVE's row of upstream's project_info.csv, or, for an extra target outside upstream's benchmark, of
    configs/extra_targets/project_info.csv, in upstream's columns (D-075)."""
    for row in benchmark_rows("project_info.csv")[1]:
        if row["cve_id"] == cve:
            return row
    raise KeyError(f"{cve} is not in upstream's project_info.csv (nor in configs/extra_targets/)")


def prepare(cve: str, paths: LwtPaths, runner: CodeQLRunner, sources_only: bool = False,
            db_timeout: float = 1800, recipe: dict = RECIPE) -> dict | None:
    row = project_row(cve)
    owner, name = row["github_username"], row["github_repository_name"]
    root = paths.data / "data" / "subjects"
    repo = root / "repos" / f"{owner}__{name}"
    if not repo.exists():
        subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", row["github_url"] + ".git", str(repo)], check=True)
    buggy = row["buggy_commit_id"]
    fixes = [c for c in row["fix_commit_ids"].split(";") if c.strip()]
    # Latest fix by committer time, as upstream's get_cve_repos.py chooses.
    fix = max(fixes, key=lambda c: int(git(repo, "log", "-1", "--format=%ct", c)))
    out = root / "src" / cve
    trees = {}
    for label, commit in (("vulnerable", buggy), ("fixed", fix)):
        dst = out / label
        if not dst.exists():
            dst.mkdir(parents=True)
            subprocess.run(f"git -C {repo} archive {commit} | tar -x -C {dst}", shell=True, check=True)
        trees[label] = dst
    diff = out / "fix.diff"
    if not diff.exists():
        diff.write_text(git(repo, "diff", buggy, fix) + "\n")
    cve_patch = out / "fix.cve.diff"
    if not cve_patch.exists():
        cve_patch.write_text(cve_diff(repo, buggy, fix, fixes))
    main_stat = git(repo, "diff", "--shortstat", buggy, fix, "--", "src/main")
    if sources_only:
        return None

    qdir = runner.codeql_home / "qlpacks/codeql/java-queries/1.6.1/Security/CWE/CWE-022"
    record = {"cve": cve, "cwe": row["cwe_id"], "repository": f"{owner}/{name}", "buggy_commit": buggy,
              "fix_commit": fix, "n_fix_commits": len(fixes), "diff": str(diff),
              "diff_lines": sum(1 for _ in diff.open(errors="replace")), "main_source_diff": main_stat,
              "cve_diff": str(cve_patch), "cve_diff_lines": sum(1 for _ in cve_patch.open(errors="replace"))}
    for label, src in trees.items():
        db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record"), build_recipe=recipe),
                              timeout_s=db_timeout)
        record[f"{label}_db"] = str(db.database)
        record[f"{label}_db_key"] = db.key
        # the dependency fields that subject_rows' refresh would write, so a subject prepared with
        # --no-subjects-csv has them too (D-075; review EX-007)
        deps = dependency_resolution_stats(db.path)
        record[f"{label}_deps"] = deps
        record[f"{label}_build_tool"] = deps["build_tool"] or "none"
        record[f"{label}_deps_status"] = deps["status"]
        for q in S_QUERIES:
            record[f"s_{label}_{q.removesuffix('.ql')}"] = runner.analyze(db, qdir / q).num_results
    manifest = root / "manifests" / f"{cve}.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    record["published"] = datetime.now().astimezone().isoformat(timespec="seconds")   # when it became ready
    manifest.write_text(json.dumps(record, indent=2))
    return record


SUBJECT_COLUMNS = ["cve", "cwe", "repository", "n_fix_commits", "diff_lines", "main_source_diff",
                   "s_vulnerable_TaintedPath", "s_vulnerable_ZipSlip", "s_fixed_TaintedPath", "s_fixed_ZipSlip",
                   "vulnerable_build_tool", "vulnerable_deps_status", "fixed_build_tool", "fixed_deps_status",
                   "vulnerable_db_key", "fixed_db_key"]


def subject_rows(paths: LwtPaths, *, refresh: bool = True, skip: frozenset[str] = frozenset()) -> list[dict]:
    """Every prepared subject's manifest, in CVE order. REFRESH classifies each database's dependency resolution again
    from its build log and writes it back to the manifest, so every manifest has the current classification; without
    it the manifests' recorded classification is used and nothing is written (`python -m lwt.evaluate`). Subjects in
    SKIP are not read."""
    rows = []
    for p in sorted((paths.data / "data/subjects/manifests").glob("*.json")):
        if p.stem in skip:
            continue
        r = json.loads(p.read_text())
        if refresh:
            for label in ("vulnerable", "fixed"):
                r[f"{label}_deps"] = dependency_resolution_stats(Path(r[f"{label}_db"]).parent)
                r[f"{label}_build_tool"] = r[f"{label}_deps"]["build_tool"] or "none"
                r[f"{label}_deps_status"] = r[f"{label}_deps"]["status"]
            p.write_text(json.dumps(r, indent=2))
        rows.append(r)
    return rows


def write_subjects_csv(rows: list[dict], path: Path) -> None:
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=SUBJECT_COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def update_subjects_csv(paths: LwtPaths) -> None:
    write_subjects_csv(subject_rows(paths), REPO_ROOT / "reports" / "subjects.csv")


def main(cves: list[str]) -> int:
    sources_only = "--sources-only" in cves
    # D-075: --no-subjects-csv prepares only the named subjects; refreshing reports/subjects.csv would rewrite every
    # other subject's manifest (subject_rows), which the frozen Stage 6 record pins.
    subjects_csv = "--no-subjects-csv" not in cves
    db_timeout = next((float(c.split("=", 1)[1]) for c in cves if c.startswith("--db-timeout=")), 1800)
    recipe = {**RECIPE, "unresolved_ok": True} if "--unresolved-ok" in cves else RECIPE
    cves = [c for c in cves if not c.startswith("--")]
    paths = LwtPaths.from_env()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    failed = []
    for cve in cves:
        try:
            r = prepare(cve, paths, runner, sources_only, db_timeout, recipe)
            if r is None:
                print(f"{cve}: sources ready", flush=True)
                continue
            print(f"{cve}: S alerts vul={r['s_vulnerable_TaintedPath'] + r['s_vulnerable_ZipSlip']} "
                  f"fix={r['s_fixed_TaintedPath'] + r['s_fixed_ZipSlip']}; main diff: {r['main_source_diff']}", flush=True)
        except Exception as e:  # report and continue with the next subject
            failed.append(cve)
            print(f"{cve}: FAILED {type(e).__name__}: {e}", flush=True)
    if not sources_only and subjects_csv:
        update_subjects_csv(paths)
    print(f"done; failed: {failed}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
