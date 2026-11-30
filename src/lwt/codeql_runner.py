"""CPU-only CodeQL runner with content-addressed caches (handoff §8, D-018, D-021).

- Database key: source-tree digest, variant digest, build recipe, language,
  build mode and CodeQL identity. A changed or transformed program therefore
  always gets its own database. A source tree whose digest differs from the
  request is refused.
- Query-result key: query digest, a digest of every QL file in the query's
  own pack (so a changed imported module never reuses a result), database
  key, the database's content digest (what extraction actually produced) and
  CodeQL identity.
- At most `execution.max_codeql_concurrency` CodeQL jobs run at once across
  processes (slot locks; D-039). Every job has explicit `--threads`/`--ram`,
  low priority, its own process group and a private HOME. Maven's repository
  (buildless dependency resolution) lives under the data root.
- One process at a time builds a database key, and one at a time evaluates on
  a database (CodeQL locks a database's cache while it evaluates, D-052):
  callers that share a database, such as every target's probes, wait for each
  other and then read the cache; different keys and databases stay parallel
  (review S5-002). A per-key lock is taken before a slot, a per-database lock
  after one, so no lock order can cycle.
- The operator's stop (lwt.process.STOP) ends a wait for a slot or a lock, and
  stops a running job's process group (review S5-008).
- A failed run raises an error kind. It never yields an empty SARIF.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import uuid
import zipfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from lwt.codeql_wrapper import hold_slot
from lwt.config import MAVEN_CENTRAL_ENV, LwtPaths, canonical_hash, load_project_config
from lwt.process import lock_unless_stopped, pause, run_process
from lwt.provenance import file_sha256, tree_digest
from lwt.schemas import ErrorKind


class CodeQLError(RuntimeError):
    def __init__(self, message: str, kind: ErrorKind) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class CodeQLIdentity:
    version: str
    sha: str


def codeql_identity(codeql_home: Path) -> CodeQLIdentity:
    out = subprocess.run([str(codeql_home / "codeql"), "version", "--format=json"],
                         check=True, capture_output=True, text=True, timeout=120).stdout
    info = json.loads(out)
    return CodeQLIdentity(version=info["version"], sha=info["sha"])


@dataclass(frozen=True)
class DbSpec:
    source_digest: str
    language: str = "java"
    build_mode: str = "none"
    variant_digest: str | None = None
    build_recipe: Mapping[str, Any] = field(default_factory=dict)

    def key(self, ident: CodeQLIdentity) -> str:
        return canonical_hash({"spec": {**asdict(self), "build_recipe": dict(self.build_recipe)},
                               "codeql": asdict(ident)})


@dataclass(frozen=True)
class DbRecord:
    key: str
    path: Path            # directory holding the CodeQL database ("db") and metadata
    spec: DbSpec
    cached: bool
    meta: dict[str, Any]

    @property
    def database(self) -> Path:
        return self.path / "db"


@dataclass(frozen=True)
class QueryResult:
    key: str
    sarif_path: Path
    cached: bool
    num_results: int


def sarif_summary(sarif_path: Path) -> dict[str, Any]:
    """Validate a SARIF log; a failed or malformed run is never read as 'no alerts'."""
    try:
        runs = json.loads(sarif_path.read_text())["runs"]
        if not isinstance(runs, list) or not runs:
            raise ValueError("no runs")
        rules: set[str] = set()
        for run in runs:
            invocations = run.get("invocations")
            if not invocations or not all(i.get("executionSuccessful") is True for i in invocations):
                raise ValueError("no successful invocation record")
            if not isinstance(run.get("results"), list):
                raise ValueError("run has no results array")
            rules |= {r.get("id") for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        return {"runs": len(runs), "results": sum(len(r["results"]) for r in runs), "rules": rules}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise CodeQLError(f"invalid SARIF {sarif_path}: {e}", ErrorKind.HARNESS) from e


_FAILED_ARTIFACT = re.compile(r"(?:Could not transfer artifact|Failed to read artifact descriptor for) (\S+)")


def dependency_resolution_stats(build_dir: Path) -> dict[str, Any]:
    """Summarize buildless dependency resolution from a database build log (reviews S1-010, S2-007).

    ``build_tool`` is the one CodeQL found (Maven, Gradle or None). ``status``:
    "none" (no build tool), "ok", "partial" (some artifacts failed to resolve;
    recorded, and reported with every result on this database) or "failed".
    Maven fails when nothing was downloaded. Gradle fails when its build or
    dependency graph failed: CodeQL then extracts without dependencies.
    """
    log = (build_dir / "create.log").read_text(errors="replace") if (build_dir / "create.log").exists() else ""
    tool = next((t for t in ("Maven", "Gradle") if f"Found usable build tool {t}" in log), None)
    stats: dict[str, Any] = {
        "build_tool": tool,
        "maven_used": tool == "Maven",
        "downloaded": log.count("Downloaded from"),
        "failed_transfers": log.count("Could not transfer") + log.count("Failed to read artifact descriptor")
                            + log.count("Could not resolve"),
        "failed_artifacts": sorted(set(_FAILED_ARTIFACT.findall(log)))[:100],
    }
    if tool is None:
        stats["status"] = "none"
    elif tool == "Gradle" and ("BUILD FAILED" in log or "dependency graph failed" in log):
        stats["status"] = "failed"
    elif stats["failed_transfers"] == 0:
        stats["status"] = "ok"
    else:
        stats["status"] = "failed" if tool == "Maven" and stats["downloaded"] == 0 else "partial"
    return stats


def resolution_failed(stats: Mapping[str, Any], *, required: bool) -> bool:
    """Required Maven resolution that failed outright: our setup is broken (the Maven settings bug found
    in Stage 1), and caching that database under a key that claims resolution would poison the cache.
    A failed Gradle graph is the project's own build failing; CodeQL extracts without dependencies, and
    the database is kept with its status recorded."""
    return required and stats["status"] == "failed" and stats.get("build_tool", "Maven") == "Maven"


def db_content_digest(database: Path) -> str:
    """What a database was extracted to: its dataset (without evaluation caches) and source archive.

    Two builds of one request can differ, e.g. when dependency resolution
    differs, so results are keyed on this, not only on the request (review
    S1-010). Upstream's `database cleanup` and query runs touch only caches.
    """
    h = hashlib.sha256()
    for f in sorted(database.rglob("*")):
        rel = f.relative_to(database).as_posix()
        if f.is_file() and (rel == "src.zip" or (rel.startswith("db-") and "/cache/" not in rel)):
            h.update(f"{rel}\0{file_sha256(f)}\n".encode())
    return h.hexdigest()


_PACK_FILES = ("qlpack.yml", "codeql-pack.yml", "codeql-pack.lock.yml")


def pack_digest(query: Path, codeql_home: Path) -> str:
    """Digest of every QL file and pack file in the query's own pack (review S1-009).

    The bundle's packs are covered by the CodeQL identity, so a query inside
    the distribution needs nothing more.
    """
    if query.is_relative_to(codeql_home):
        return "codeql-distribution"
    root = next((d for d in query.parents if any((d / f).is_file() for f in _PACK_FILES[:2])), query.parent)
    h = hashlib.sha256()
    for f in sorted(root.rglob("*")):
        if f.is_file() and (f.suffix in (".ql", ".qll") or f.name in _PACK_FILES):
            h.update(f"{f.relative_to(root).as_posix()}\0{file_sha256(f)}\n".encode())
    return h.hexdigest()


def db_source_files(db: DbRecord, source_root: Path) -> set[str]:
    """Source files actually extracted into a database (from its src.zip), relative to the tree it was
    built from: the private copy recorded as build_root, or SOURCE_ROOT for databases built before it."""
    prefix = (db.meta.get("build_root") or str(source_root.resolve())).strip("/") + "/"
    with zipfile.ZipFile(db.database / "src.zip") as z:
        return {n.lstrip("/")[len(prefix):] for n in z.namelist() if n.lstrip("/").startswith(prefix)}


def maven_settings(mirror: str) -> str:
    """Maven user settings that fetch Maven Central's repository (id "central") from MIRROR, a mirror with Central's
    layout (D-075). Buildless extraction reaches Central twice: the system Maven it runs for its dependency graph, and
    its own resolver (the declared dependencies and those its package index guesses from imports), which applies the
    mirrors of ${user.home}/.m2/settings.xml. Each CodeQL call gets this file in its private user.home
    (`CodeQLRunner._codeql`), never in ~/.m2 or Maven's global settings. Gradle's own repositories are not covered:
    a Gradle build's mavenCentral() still names Central (review MIRROR-003)."""
    url = mirror.rstrip("/").replace("&", "&amp;").replace("<", "&lt;")
    return ('<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">\n  <mirrors>\n    <mirror>\n'
            '      <id>lwt-maven-central-mirror</id>\n      <mirrorOf>central</mirrorOf>\n'
            f'      <url>{url}</url>\n    </mirror>\n  </mirrors>\n</settings>\n')


CENTRAL_BASES = ("https://repo1.maven.org/maven2/", "https://repo.maven.apache.org/maven2/")


def wrapper_dist_dir(home: Path, url: str) -> Path:
    """Where the takari Maven wrapper (0.x, as CVE-2020-8570's tree carries) looks for the distribution at URL under
    its MAVEN_USER_HOME, HOME: wrapper/dists/<zip name without extension>/<MD5 of URL in base 32>, the digits of
    Java's BigInteger.toString(32) (its PathAssembler)."""
    n, digits = int.from_bytes(hashlib.md5(url.encode()).digest(), "big"), ""
    while n:
        n, r = divmod(n, 32)
        digits = "0123456789abcdefghijklmnopqrstuv"[r] + digits
    return home / "wrapper" / "dists" / url.rsplit("/", 1)[-1].rsplit(".", 1)[0] / (digits or "0")


def install_wrapper_distribution(home: Path, url: str, mirror: str) -> dict:
    """The Maven distribution at URL, a Central location, fetched from the same path under MIRROR, checked against the
    mirror's .sha1, and unpacked (file modes kept) where the takari wrapper finds it under HOME, so the wrapper never
    downloads it (D-075, review MIRROR-002). Installed once: a later call finds it."""
    import urllib.request
    import zipfile
    target, name = wrapper_dist_dir(home, url), url.rsplit("/", 1)[-1]
    source = mirror.rstrip("/") + "/" + next(url[len(b):] for b in CENTRAL_BASES if url.startswith(b))
    if not (target / name).exists():
        with urllib.request.urlopen(source, timeout=120) as r:
            data = r.read()
        with urllib.request.urlopen(source + ".sha1", timeout=60) as r:
            want = re.search(rb"\b[0-9a-fA-F]{40}\b", r.read())
        if not want or hashlib.sha1(data).hexdigest() != want.group(0).decode().lower():
            raise CodeQLError(f"{source}: the mirror's checksum does not match its distribution", ErrorKind.BUILD)
        tmp = target.with_name(f"{target.name}.tmp-{uuid.uuid4().hex[:8]}")
        tmp.mkdir(parents=True)
        (tmp / name).write_bytes(data)
        with zipfile.ZipFile(tmp / name) as z:
            for info in z.infolist():
                z.extract(info, tmp)
                if (mode := info.external_attr >> 16) and not info.is_dir():
                    os.chmod(tmp / info.filename, mode & 0o777)
        shutil.rmtree(target, ignore_errors=True)
        os.replace(tmp, target)
    return {"url": url, "from": source, "sha1": hashlib.sha1((target / name).read_bytes()).hexdigest()}


class CodeQLRunner:
    def __init__(self, paths: LwtPaths, codeql_home: Path, *, threads: int = 4, ram_mb: int = 8192,
                 cache_root: Path | None = None, scratch_root: Path | None = None) -> None:
        self.codeql_home = codeql_home.resolve()
        self.ident = codeql_identity(self.codeql_home)
        self.threads, self.ram_mb = threads, ram_mb
        root = cache_root or paths.cache
        self.db_root = root / "codeql-dbs"
        self.result_root = root / "codeql-results"
        self.maven_repo = root / "maven-repository"
        self.gradle_home = root / "gradle"                    # Gradle's caches and wrapper distributions (D-033)
        self.wrapper_home = root / "maven-wrapper-home"       # Maven wrapper distributions from a mirror (D-075)
        self.common_caches = root / "codeql-common-caches"   # compiled query plans persist between jobs
        self.scratch = scratch_root or paths.runs / "_codeql"
        self.key_locks = root / "locks"                      # created when a build or an evaluation first needs one
        for d in (self.db_root, self.result_root, self.maven_repo, self.gradle_home, self.common_caches, self.scratch):
            d.mkdir(parents=True, exist_ok=True)
        # At most max_codeql_concurrency CodeQL jobs on this machine, whatever cache a runner uses (tests
        # included): each holds one of the slot lock files codeql.lock, codeql.lock.1, ... (D-018, D-039).
        self.lock_path = paths.cache / "codeql.lock"
        execution = load_project_config()["execution"]
        self.slots = int(execution["max_codeql_concurrency"])
        # Each analysis gets the same declared limit as upstream QLCoder's own CodeQL calls, so a query that QLCoder
        # could evaluate is never cut short by refinement or the evaluator (D-062; the default was an undeclared 900 s).
        self.analyze_timeout_s = float(execution["codeql_call_timeout_s"])
        paths.cache.mkdir(parents=True, exist_ok=True)
        for name in [self.lock_path] + [Path(f"{self.lock_path}.{i}") for i in range(1, self.slots)]:
            if not name.exists() and os.access(paths.cache, os.W_OK):
                name.touch()

    @contextmanager
    def _lock(self) -> Iterator[None]:
        """A CodeQL slot. The operator's stop ends a wait for one (Stopped; review S5-008)."""
        with hold_slot(str(self.lock_path), self.slots, pause=partial(pause, what="a CodeQL slot")) as f:
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    @contextmanager
    def _key_lock(self, name: str) -> Iterator[None]:
        """An flock on <cache root>/locks/NAME.lock, held across processes (review S5-002). The operator's stop ends
        a wait for it (Stopped; review S5-008)."""
        self.key_locks.mkdir(exist_ok=True)
        with (self.key_locks / f"{name}.lock").open("a") as f:   # closing the file releases the lock
            lock_unless_stopped(f, f"the CodeQL lock {name}")
            yield

    def _wrapper_env(self, work: Path) -> tuple[dict[str, str], dict | None]:
        """With a mirror of Maven Central ($LWT_MAVEN_CENTRAL), what keeps the source tree WORK's own Maven wrapper
        off Central (review MIRROR-002): newer wrappers read MVNW_REPOURL; the takari wrapper downloads the Maven
        distribution its .mvn/wrapper/maven-wrapper.properties names, so a distribution on Central is installed
        from the mirror under a MAVEN_USER_HOME of its own, where the wrapper finds it. The environment, and what
        was installed (None without a wrapper on Central)."""
        mirror = os.environ.get(MAVEN_CENTRAL_ENV)
        if not mirror:
            return {}, None
        env = {"MVNW_REPOURL": mirror.rstrip("/")}
        props = work / ".mvn" / "wrapper" / "maven-wrapper.properties"
        url = next((line.split("=", 1)[1].strip().replace("\\:", ":") for line in
                    (props.read_text(errors="replace").splitlines() if props.is_file() else [])
                    if line.strip().startswith("distributionUrl=")), None)
        if not url or not url.startswith(CENTRAL_BASES):
            return env, None
        with self._key_lock(f"wrapper-{wrapper_dist_dir(Path('.'), url).name}"):
            installed = install_wrapper_distribution(self.wrapper_home, url, mirror)
        return {**env, "MAVEN_USER_HOME": str(self.wrapper_home)}, installed

    def _codeql(self, args: list[str], *, cwd: Path, log: Path, timeout_s: float,
                extra_env: Mapping[str, str] | None = None) -> int:
        """Run `codeql ARGS` in its own process group with a private HOME (and EXTRA_ENV); -1 on timeout."""
        home = self.scratch / uuid.uuid4().hex[:12]
        home.mkdir(parents=True)
        if mirror := os.environ.get(MAVEN_CENTRAL_ENV):              # D-075: Maven Central from a mirror
            (home / ".m2").mkdir()
            (home / ".m2" / "settings.xml").write_text(maven_settings(mirror))
        # Java takes user.home from the password database, not HOME, so it is set explicitly: buildless
        # Gradle builds had written 3.1 GB to the operator's ~/.gradle (D-033).
        jvm = f"-Dmaven.repo.local={self.maven_repo} -Duser.home={home}"
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "GRADLE_USER_HOME": str(self.gradle_home),
               "JAVA_TOOL_OPTIONS": jvm, "MAVEN_OPTS": jvm}
        if mirror:      # CodeQL drops JAVA_TOOL_OPTIONS for the extractor's JVM, whose resolver must read these
            env["SEMMLE_JAVA_EXTRACTOR_JVM_ARGS"] = f"-Duser.home={home}"    # settings too (review MIRROR-001)
        env.update(extra_env or {})
        try:
            res = run_process(["nice", "-n", "10", str(self.codeql_home / "codeql"), *args], cwd=cwd, env=env,
                              timeout_s=timeout_s, stdout_path=log, stderr_path=log.with_suffix(".stderr.log"))
        finally:
            shutil.rmtree(home, ignore_errors=True)
        return -1 if res.timed_out else (res.returncode if res.returncode is not None else -1)

    # -- databases --------------------------------------------------------------
    def create_db(self, src: Path, spec: DbSpec, *, timeout_s: float = 1800) -> DbRecord:
        src = src.resolve(strict=True)
        actual = tree_digest(src, symlinks="record")
        if actual != spec.source_digest:
            raise CodeQLError(f"source digest {actual} != requested {spec.source_digest}; "
                              "a changed or transformed tree needs its own DbSpec", ErrorKind.EXTRACTION)
        key = spec.key(self.ident)
        final = self.db_root / key
        if (final / "LWT_DB.json").is_file():
            return DbRecord(key, final, spec, True, json.loads((final / "LWT_DB.json").read_text()))
        # One build per key: a second cold caller waits here, without a slot, and then finds the database (S5-002).
        with self._key_lock(f"build-{key}"), self._lock():
            if (final / "LWT_DB.json").is_file():
                return DbRecord(key, final, spec, True, json.loads((final / "LWT_DB.json").read_text()))
            tmp = self.db_root / f".{key}.tmp-{uuid.uuid4().hex[:8]}"
            tmp.mkdir()
            log = tmp / "create.log"
            # The build runs on a private copy: buildless Gradle writes into its source root (.gradle/
            # and the like), which changed six subject trees and broke their identity (review S2-011).
            work = self.scratch / f"src-{key[:16]}-{uuid.uuid4().hex[:8]}"
            shutil.copytree(src, work, symlinks=True)
            try:
                wrapper_env, wrapper = self._wrapper_env(work)
                rc = self._codeql(["database", "create", str(tmp / "db"), f"--language={spec.language}",
                                   f"--build-mode={spec.build_mode}", f"--source-root={work}",
                                   f"--threads={self.threads}", f"--ram={self.ram_mb}", "--overwrite"],
                                  cwd=tmp, log=log, timeout_s=timeout_s, extra_env=wrapper_env)
            finally:
                shutil.rmtree(work, ignore_errors=True)
            if rc != 0:
                raise CodeQLError(f"database create failed (rc={rc}); see {log}", ErrorKind.EXTRACTION)
            resolution = dependency_resolution_stats(tmp)
            # A recipe with "unresolved_ok" keeps a Maven database whose project build cannot resolve anything,
            # as a failed Gradle graph is kept: the status is recorded and reported with every result (D-056).
            if resolution_failed(resolution, required=spec.build_recipe.get("dependency_network") == "maven-central"
                                 and not spec.build_recipe.get("unresolved_ok")):
                raise CodeQLError(f"dependency resolution failed entirely; see {log}", ErrorKind.BUILD)
            meta = {"key": key, "spec": {**asdict(spec), "build_recipe": dict(spec.build_recipe)},
                    "content_sha256": db_content_digest(tmp / "db"),
                    "codeql": asdict(self.ident), "create_log_sha256": file_sha256(log),
                    "dependency_resolution": resolution, "source_root": str(src), "build_root": str(work),
                    "threads": self.threads, "ram_mb": self.ram_mb,
                    **({"maven_mirror": m} if (m := os.environ.get(MAVEN_CENTRAL_ENV)) else {}),     # D-075
                    **({"maven_wrapper": wrapper} if wrapper else {})}
            (tmp / "LWT_DB.json").write_text(json.dumps(meta, indent=2, sort_keys=True))
            os.replace(tmp, final)
        return DbRecord(key, final, spec, False, meta)

    # -- queries ----------------------------------------------------------------
    def content_digest(self, db: DbRecord) -> str:
        """The database's content identity; computed once and stored for databases built before it existed."""
        if "content_sha256" not in db.meta:
            with self._lock():
                meta_path = db.path / "LWT_DB.json"
                meta = json.loads(meta_path.read_text())
                meta.setdefault("content_sha256", db_content_digest(db.database))
                tmp = meta_path.with_suffix(f".tmp-{uuid.uuid4().hex[:8]}")
                tmp.write_text(json.dumps(meta, indent=2, sort_keys=True))
                os.replace(tmp, meta_path)
            db.meta["content_sha256"] = meta["content_sha256"]
        return db.meta["content_sha256"]

    def query_key(self, db: DbRecord, query: Path) -> str:
        return canonical_hash({"query": file_sha256(query), "pack": pack_digest(query, self.codeql_home),
                               "db": db.key, "db_content": self.content_digest(db), "codeql": asdict(self.ident)})

    def compile(self, query: Path, *, timeout_s: float | None = None) -> None:
        """Compile one query file (inside its pack) as `analyze` does before it evaluates: under a CodeQL slot, with
        this runner's threads, RAM and plan cache, within TIMEOUT_S (by default the declared per-call limit, D-062).
        CodeQLError (COMPILE, or QUERY_TIMEOUT) if it does not compile; its log is kept then."""
        timeout_s = self.analyze_timeout_s if timeout_s is None else timeout_s
        query = query.resolve(strict=True)
        with self._lock():
            tmp = self.scratch / f"compile-{uuid.uuid4().hex[:12]}"
            tmp.mkdir(parents=True)
            rc = self._codeql(["query", "compile", f"--threads={self.threads}", f"--ram={self.ram_mb}",
                               f"--common-caches={self.common_caches}", str(query)],
                              cwd=tmp, log=tmp / "compile.log", timeout_s=timeout_s)
            if rc != 0:
                kind = ErrorKind.QUERY_TIMEOUT if rc == -1 else ErrorKind.COMPILE
                raise CodeQLError(f"query compile failed (rc={rc}); see {tmp / 'compile.log'}", kind)
            shutil.rmtree(tmp)

    def analyze(self, db: DbRecord, query: Path, *, timeout_s: float | None = None) -> QueryResult:
        """Compile, then evaluate one query file (inside its pack) on one database; each step within TIMEOUT_S,
        by default the declared per-call limit (D-062)."""
        timeout_s = self.analyze_timeout_s if timeout_s is None else timeout_s
        query = query.resolve(strict=True)
        key = self.query_key(db, query)
        out = self.result_root / key
        if (out / "LWT_RESULT.json").is_file():
            return QueryResult(key, out / "results.sarif", True, sarif_summary(out / "results.sarif")["results"])
        with self._lock():
            tmp = self.result_root / f".{key}.tmp-{uuid.uuid4().hex[:8]}"
            tmp.mkdir()
            rc = self._codeql(["query", "compile", f"--threads={self.threads}", f"--ram={self.ram_mb}",
                               f"--common-caches={self.common_caches}", str(query)],
                              cwd=tmp, log=tmp / "compile.log", timeout_s=timeout_s)
            if rc != 0:
                kind = ErrorKind.QUERY_TIMEOUT if rc == -1 else ErrorKind.COMPILE
                raise CodeQLError(f"query compile failed (rc={rc}); see {tmp / 'compile.log'}", kind)
            # A second evaluation on a database fails while CodeQL holds its cache ("the cache directory is already
            # locked", D-052), and every target shares the probes' databases: one evaluation per database at a time,
            # which may find that another caller has just made this result (review S5-002).
            with self._key_lock(f"db-{db.key}"):
                if (out / "LWT_RESULT.json").is_file():
                    shutil.rmtree(tmp)
                    return QueryResult(key, out / "results.sarif", True, sarif_summary(out / "results.sarif")["results"])
                rc = self._codeql(["database", "analyze", str(db.database), str(query), "--format=sarif-latest",
                                   f"--output={tmp / 'results.sarif'}", f"--threads={self.threads}",
                                   f"--ram={self.ram_mb}", f"--common-caches={self.common_caches}", "--rerun"],
                                  cwd=tmp, log=tmp / "analyze.log", timeout_s=timeout_s)
                if rc != 0:
                    kind = ErrorKind.QUERY_TIMEOUT if rc == -1 else ErrorKind.HARNESS
                    raise CodeQLError(f"database analyze failed (rc={rc}); see {tmp / 'analyze.log'}", kind)
                n = sarif_summary(tmp / "results.sarif")["results"]
                (tmp / "LWT_RESULT.json").write_text(json.dumps(
                    {"key": key, "db": db.key, "query_sha256": file_sha256(query),
                     "pack_digest": pack_digest(query, self.codeql_home), "num_results": n},
                    indent=2, sort_keys=True))
                if out.exists():
                    shutil.rmtree(out)
                os.replace(tmp, out)
        return QueryResult(key, out / "results.sarif", False, n)
