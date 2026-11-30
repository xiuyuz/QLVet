"""Sandboxed CodeQL runner: cache keys and invalidation (handoff §8, §17)."""

from __future__ import annotations

import os
import shutil

import pytest

from lwt.codeql_runner import (CodeQLError, CodeQLRunner, DbSpec, db_content_digest, dependency_resolution_stats,
                               resolution_failed, sarif_summary)
from lwt.config import LwtPaths
from lwt.provenance import tree_digest


def test_dependency_resolution_is_classified(tmp_path):   # review S1-010
    # Regression: Maven inside the old sandbox ignored settings.xml, every
    # transfer failed, and the database was cached under a key claiming
    # Maven Central resolution.
    log = tmp_path / "create.log"
    log.write_text("Found usable build tool Maven.\n" + "Could not transfer artifact g:a:jar:1 from central\n" * 16)
    stats = dependency_resolution_stats(tmp_path)
    assert stats["status"] == "failed" and stats["failed_artifacts"] == ["g:a:jar:1"]
    assert resolution_failed(stats, required=True) and not resolution_failed(stats, required=False)
    log.write_text("Found usable build tool Maven.\nDownloaded from central: a\n"
                   "Could not transfer artifact g:b:jar:2 from central\n")
    stats = dependency_resolution_stats(tmp_path)
    assert stats["status"] == "partial" and not resolution_failed(stats, required=True)   # kept, and flagged
    log.write_text("Found usable build tool Maven.\nDownloaded from central: a\n")
    assert dependency_resolution_stats(tmp_path)["status"] == "ok"


def test_gradle_resolution_is_classified_too(tmp_path):   # review S2-007: goomph and testng were "none"
    log = tmp_path / "create.log"
    log.write_text("Found usable build tool Gradle.\nBUILD FAILED\n"
                   "Running gradle to determine the project dependency graph failed. Continuing anyway.\n")
    stats = dependency_resolution_stats(tmp_path)
    assert stats["build_tool"] == "Gradle" and stats["status"] == "failed"
    assert not resolution_failed(stats, required=True)        # extracted without dependencies; kept and reported
    log.write_text("Found usable build tool Gradle.\nCould not resolve all files for configuration ':classpath'.\n")
    assert dependency_resolution_stats(tmp_path)["status"] == "partial"
    log.write_text("no build tool here\n")
    assert dependency_resolution_stats(tmp_path)["status"] == "none"


@pytest.fixture(scope="module")
def runner(tmp_path_factory, data_root, codeql_home, repo_root):
    cache = tmp_path_factory.mktemp("cqcache", numbered=True)
    # Cache and scratch live outside the repo; the data root is the real one
    # (tools are mounted read-only from it).
    paths = LwtPaths(repo=repo_root, data=data_root)
    return CodeQLRunner(paths, codeql_home, threads=2, ram_mb=4096, cache_root=cache,
                        scratch_root=tmp_path_factory.mktemp("cqscratch", numbered=True))


@pytest.fixture()
def fixture_src(tmp_path, repo_root):
    src = tmp_path / "src"
    fx = repo_root / "fixtures" / "java" / "FIX-PT-MIN-001"
    shutil.copytree(fx / "vulnerable" / "src", src)
    shutil.copytree(fx / "stubs", src, dirs_exist_ok=True)
    return src


def _taintedpath(codeql_home, provenance):
    pack = provenance["codeql"]["java_queries_pack"]
    return codeql_home / "qlpacks" / "codeql" / "java-queries" / pack / "Security" / "CWE" / "CWE-022" / "TaintedPath.ql"


@pytest.mark.codeql
def test_db_and_query_caches_and_invalidation(runner, fixture_src, codeql_home, provenance, tmp_path):
    spec = DbSpec(source_digest=tree_digest(fixture_src, symlinks="record"))
    db = runner.create_db(fixture_src, spec)
    assert not db.cached and db.database.is_dir()
    assert runner.create_db(fixture_src, spec).cached

    query = _taintedpath(codeql_home, provenance)
    r1 = runner.analyze(db, query)
    assert r1.num_results == 1 and not r1.cached
    assert runner.analyze(db, query).cached
    # Changing a module the query imports, and nothing else, invalidates the result (review S1-009).
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: lwt/gate\nversion: 0.0.1\ndependencies:\n  codeql/java-all: \"*\"\n")
    (pack / "Gate.qll").write_text("predicate gate() { any() }\n")
    (pack / "Probe.ql").write_text("/**\n * @kind problem\n * @id lwt/probe\n */\nimport java\nimport Gate\n"
                                   "from Class c where gate() and c.fromSource() select c, \"c\"\n")
    before = runner.analyze(db, pack / "Probe.ql")
    (pack / "Gate.qll").write_text("predicate gate() { none() }\n")
    after = runner.analyze(db, pack / "Probe.ql")
    assert after.key != before.key and not after.cached
    assert before.num_results > 0 and after.num_results == 0

    # A mutated source tree cannot reuse the old spec, and gets a new database.
    (fixture_src / "fixture" / "app" / "FileServer.java").write_text(
        (fixture_src / "fixture" / "app" / "FileServer.java").read_text().replace("\"file\"", "\"path\""))
    with pytest.raises(CodeQLError, match="digest"):
        runner.create_db(fixture_src, spec)
    spec2 = DbSpec(source_digest=tree_digest(fixture_src, symlinks="record"), variant_digest="T00")
    db2 = runner.create_db(fixture_src, spec2)
    assert db2.key != db.key and not db2.cached


@pytest.mark.codeql
def test_compile_error_is_a_compile_error_not_an_empty_result(runner, fixture_src, tmp_path):
    spec = DbSpec(source_digest=tree_digest(fixture_src, symlinks="record"))
    db = runner.create_db(fixture_src, spec)
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: lwt/test\nversion: 0.0.1\ndependencies:\n  codeql/java-all: \"*\"\n")
    (pack / "Broken.ql").write_text("import java\nfrom NoSuchClass x\nselect x\n")
    with pytest.raises(CodeQLError) as e:
        runner.analyze(db, pack / "Broken.ql")
    assert e.value.kind.value == "compile"


@pytest.mark.parametrize("run", [
    {"results": {}, "invocations": [{"executionSuccessful": True}]},           # results not a list
    {"results": []},                                                            # no invocation record
    {"results": [], "invocations": []},
    {"results": [], "invocations": [{"executionSuccessful": False}]},
    {"results": [], "invocations": [{}]},                                       # status missing
])
def test_malformed_or_failed_sarif_is_never_an_empty_result(tmp_path, run):
    import json
    p = tmp_path / "r.sarif"
    p.write_text(json.dumps({"runs": [{"tool": {"driver": {"rules": [{"id": "java/path-injection"}]}}, **run}]}))
    with pytest.raises(CodeQLError):
        sarif_summary(p)


def test_valid_sarif_with_no_results_is_accepted(tmp_path):
    import json
    p = tmp_path / "r.sarif"
    p.write_text(json.dumps({"runs": [{"tool": {"driver": {"rules": [{"id": "x"}]}}, "results": [],
                                       "invocations": [{"executionSuccessful": True}]}]}))
    assert sarif_summary(p)["results"] == 0


def test_database_content_identity_ignores_caches_but_not_the_dataset(tmp_path):   # review S1-010
    db = tmp_path / "db"
    (db / "db-java" / "default" / "cache").mkdir(parents=True)
    (db / "db-java" / "default" / "types.rel").write_bytes(b"dataset")
    (db / "db-java" / "default" / "cache" / "page").write_bytes(b"cache")
    (db / "src.zip").write_bytes(b"sources")
    (db / "log").mkdir()
    before = db_content_digest(db)
    (db / "db-java" / "default" / "cache" / "page").write_bytes(b"other cache")    # evaluation and cleanup
    (db / "log" / "x.log").write_text("log")
    assert db_content_digest(db) == before
    (db / "db-java" / "default" / "types.rel").write_bytes(b"different extraction")
    assert db_content_digest(db) != before


_FAKE_CODEQL = """#!/bin/sh
case "$1" in
  version) echo '{"version": "0.0.0-fake", "sha": "fake"}'; exit 0;;
  database)
    db="$3"
    for a in "$@"; do case "$a" in --source-root=*) root="${a#--source-root=}";; esac; done
    mkdir -p "$root/.gradle" && echo state > "$root/.gradle/state.bin"   # what buildless Gradle does
    mkdir -p "$db/db-java" && echo x > "$db/db-java/data"
    /usr/bin/python3 -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1], 'w').close()" "$db/src.zip"
    exit 0;;
esac
exit 1
"""


def test_a_build_that_writes_into_its_source_root_leaves_the_subject_tree_unchanged(tmp_path):   # review S2-011
    home = tmp_path / "codeql-home"
    home.mkdir()
    (home / "codeql").write_text(_FAKE_CODEQL)
    (home / "codeql").chmod(0o755)
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.java").write_text("class A {}\n")
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    paths.cache.mkdir(parents=True)
    runner = CodeQLRunner(paths, home, cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    spec = DbSpec(source_digest=tree_digest(src, symlinks="record"))
    db = runner.create_db(src, spec)
    assert not db.cached and not (src / ".gradle").exists()
    assert tree_digest(src, symlinks="record") == spec.source_digest
    assert runner.create_db(src, spec).cached                    # the same request finds the database again
    assert not list((tmp_path / "scratch").glob("src-*"))       # the private copy is gone
    assert db.meta["source_root"] == str(src.resolve()) and "src-" in db.meta["build_root"]


def test_changing_an_imported_component_changes_the_result_key(tmp_path):   # TEST-05; STAGE5_DESIGN §12
    """A query's result key covers every library in its pack, so an adapted component is a new key, and a
    cached result of the query with the frozen version is never reused for it. Offline: no CodeQL runs."""
    from lwt.codeql_runner import CodeQLIdentity, DbRecord
    runner = object.__new__(CodeQLRunner)                # the key only; no `codeql version` call
    runner.codeql_home, runner.ident = tmp_path / "codeql", CodeQLIdentity("2.22.2", "sha")
    db = DbRecord("K", tmp_path / "db", DbSpec(source_digest="S"), True, {"content_sha256": "C"})
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: work\n")
    query = pack / "query.ql"
    query.write_text("import java\nimport ContainmentGuard\nfrom DataFlow::Node n where isContainmentGuarded(n) "
                     "select n, \"x\"\n")
    component = pack / "ContainmentGuard.qll"
    component.write_text("predicate isContainmentGuarded(DataFlow::Node node) { any() }\n")
    frozen = runner.query_key(db, query)
    assert runner.query_key(db, query) == frozen
    component.write_text("predicate isContainmentGuarded(DataFlow::Node node) { none() }\n")   # the query is unchanged
    assert runner.query_key(db, query) != frozen


# A CodeQL that builds slowly and, as CodeQL's cache lock does (D-052), refuses a second evaluation on a database
# while one runs. It logs each build and evaluation with its database, query and times to CALLS.
_SLOW_CODEQL = """#!/bin/sh
case "$1" in
  version) echo '{"version": "0.0.0-fake", "sha": "fake"}'; exit 0;;
  query) exit 0;;
esac
db="$3"
case "$2" in
  create)
    sleep 1
    mkdir -p "$db/db-java" && echo x > "$db/db-java/data"
    /usr/bin/python3 -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1], 'w').close()" "$db/src.zip"
    echo "create $db" >> CALLS
    exit 0;;
  analyze)
    for a in "$@"; do case "$a" in --output=*) out="${a#--output=}";; esac; done
    mkdir "$db/evaluating" 2>/dev/null || { echo "the cache directory is already locked by another running process" >&2; exit 2; }
    start=$(date +%s.%N)
    sleep 1
    echo '{"runs": [{"tool": {"driver": {"rules": []}}, "results": [], "invocations": [{"executionSuccessful": true}]}]}' > "$out"
    echo "analyze $db $4 $start $(date +%s.%N)" >> CALLS
    rmdir "$db/evaluating"
    exit 0;;
esac
exit 1
"""


def _slow_runners(tmp_path, n: int) -> tuple[list[CodeQLRunner], Path]:
    """N runners on one cache, as N processes have, around _SLOW_CODEQL; and its call log."""
    home, calls = tmp_path / "codeql-home", tmp_path / "calls.log"
    home.mkdir()
    (home / "codeql").write_text(_SLOW_CODEQL.replace("CALLS", str(calls)))
    (home / "codeql").chmod(0o755)
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    paths.cache.mkdir(parents=True)
    return [CodeQLRunner(paths, home, cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
            for _ in range(n)], calls


def _concurrently(*calls) -> tuple[list, list[Exception]]:
    """Run each (function, *args) in its own thread, all released at once; their results, and what they raised."""
    import threading
    barrier, results, errors = threading.Barrier(len(calls)), [None] * len(calls), []

    def run(i, f, *args):
        barrier.wait()
        try:
            results[i] = f(*args)
        except Exception as e:                    # noqa: BLE001 - reported by the test
            errors.append(e)
    threads = [threading.Thread(target=run, args=(i, *c)) for i, c in enumerate(calls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results, errors


def _source(tmp_path, name: str) -> tuple[Path, DbSpec]:
    src = tmp_path / name
    src.mkdir()
    (src / "A.java").write_text(f"class {name} {{}}\n")
    return src, DbSpec(source_digest=tree_digest(src, symlinks="record"))


def test_concurrent_cold_builds_of_one_key_build_it_once(tmp_path):   # review S5-002
    """Two cold callers of one database key (two targets' probes): one builds it, the other waits and reads it
    from the cache, instead of building it too and failing to publish over the first."""
    (a, b), calls = _slow_runners(tmp_path, 2)
    src, spec = _source(tmp_path, "Probe")
    dbs, errors = _concurrently((a.create_db, src, spec), (b.create_db, src, spec))
    assert errors == []
    assert {d.key for d in dbs} == {spec.key(a.ident)} and sorted(d.cached for d in dbs) == [False, True]
    assert calls.read_text().count("create ") == 1


def test_evaluations_on_one_database_run_one_at_a_time_and_others_in_parallel(tmp_path):   # review S5-002
    """Evaluations on one database (the shared probes') wait for each other, so none fails on CodeQL's cache lock,
    and one that another caller has just made is read from the cache; another database's runs alongside."""
    runners, calls = _slow_runners(tmp_path, 4)
    shared, other = (runners[0].create_db(*_source(tmp_path, n)) for n in ("Shared", "Other"))
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: work\n")
    for q in ("q1", "q2"):
        (pack / f"{q}.ql").write_text(f"select {q[1]}\n")
    q1, q2 = pack / "q1.ql", pack / "q2.ql"
    results, errors = _concurrently((runners[0].analyze, shared, q1), (runners[1].analyze, shared, q1),
                                    (runners[2].analyze, shared, q2), (runners[3].analyze, other, q1))
    assert errors == []
    assert sorted(r.cached for r in results[:2]) == [False, True] and results[0].key == results[1].key
    runs = [line.split() for line in calls.read_text().splitlines() if line.startswith("analyze ")]
    by_db = {db: sorted((float(s), float(e)) for _, d, _, s, e in runs if d == db)
             for db in (str(shared.database), str(other.database))}
    assert [len(v) for v in by_db.values()] == [2, 1]                  # q1 ran once on the shared database
    (s1, e1), (s2, e2) = by_db[str(shared.database)]
    (so, eo), = by_db[str(other.database)]
    assert e1 <= s2 and so < e2 and eo > s1                            # one at a time there; the other alongside


def test_analyses_get_the_declared_per_call_limit(tmp_path):   # D-062
    """Our analyses run under the declared limit of upstream QLCoder's own CodeQL calls, not an undeclared 900 s: the
    pilot lost a refinement step when a query that QLCoder had evaluated in 1063 s timed out there."""
    from lwt.config import load_project_config
    (runner,), _ = _slow_runners(tmp_path, 1)
    db = runner.create_db(*_source(tmp_path, "Limit"))
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: work\n")
    (pack / "q.ql").write_text("select 1\n")
    seen, real = [], runner._codeql
    runner._codeql = lambda args, **kw: seen.append((args[:2], kw["timeout_s"])) or real(args, **kw)
    runner.analyze(db, pack / "q.ql")
    limit = float(load_project_config()["execution"]["codeql_call_timeout_s"])
    assert limit > 900 and seen == [(["query", "compile"], limit), (["database", "analyze"], limit)]


def test_the_operators_stop_ends_a_wait_for_a_key_lock_or_a_slot(tmp_path, operator_stop):   # verification of S5-008
    """A runner waiting for a database's key lock or for a CodeQL slot holds no work: the operator's stop, set while
    it waits, ends the wait (Stopped), instead of the wait going on until the holders' jobs end (up to a job's
    timeout). Without the stop it waits, as before (the S5-002 tests above)."""
    import fcntl
    import threading
    import time
    from lwt.process import Stopped
    (runner,), _ = _slow_runners(tmp_path, 1)
    runner.key_locks.mkdir(exist_ok=True)
    slots = [runner.lock_path, *(runner.lock_path.with_name(f"codeql.lock.{i}") for i in range(1, runner.slots))]
    key = runner.key_locks / "db-K.lock"
    for wait, files, what in ((lambda: runner._key_lock("db-K"), [key], "the CodeQL lock db-K"),
                              (runner._lock, slots, "a CodeQL slot")):
        held = [open(f, "a") for f in files]
        for f in held:
            fcntl.flock(f, fcntl.LOCK_EX)                                     # other processes' jobs hold them
        timers = [threading.Timer(0.3, operator_stop.set),                    # the stop, while the runner waits
                  threading.Timer(10, lambda: [fcntl.flock(f, fcntl.LOCK_UN) for f in held])]   # the jobs end
        for t in timers:
            t.start()
        start = time.monotonic()
        try:
            with pytest.raises(Stopped, match=f"while waiting for {what}"), wait():
                pass
        finally:
            for t in timers:
                t.cancel()
            for f in held:
                f.close()
        assert time.monotonic() - start < 5, what                           # long before the jobs ended
        operator_stop.clear()


_FAKE_MAVEN_UNRESOLVED = _FAKE_CODEQL.replace(   # a Maven build whose own repositories are unreachable
    'mkdir -p "$db/db-java"',
    'echo "Found usable build tool Maven."; echo "Could not transfer artifact g:a:pom:1 from spring"\n'
    '    mkdir -p "$db/db-java"')


def test_a_recipe_may_keep_a_maven_database_that_resolved_nothing(tmp_path):   # D-056
    home = tmp_path / "codeql-home"
    home.mkdir()
    (home / "codeql").write_text(_FAKE_MAVEN_UNRESOLVED)
    (home / "codeql").chmod(0o755)
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.java").write_text("class A {}\n")
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    paths.cache.mkdir(parents=True)
    runner = CodeQLRunner(paths, home, cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    recipe = {"dependency_network": "maven-central", "runner": "host"}
    digest = tree_digest(src, symlinks="record")
    with pytest.raises(CodeQLError, match="resolution failed entirely"):     # the default still refuses it
        runner.create_db(src, DbSpec(source_digest=digest, build_recipe=recipe))
    db = runner.create_db(src, DbSpec(source_digest=digest, build_recipe={**recipe, "unresolved_ok": True}))
    assert db.meta["dependency_resolution"]["status"] == "failed"                  # kept, with its status recorded
    assert db.meta["spec"]["build_recipe"]["unresolved_ok"] is True              # and its key says so


def test_a_mirror_of_maven_central_reaches_each_codeql_call_through_its_private_user_home(tmp_path, monkeypatch):
    """D-075: with $LWT_MAVEN_CENTRAL set, each CodeQL call's private user.home holds Maven user settings mirroring
    Central's repository there (the buildless extractor's Maven and its resolver read them), the database records
    the mirror, and nothing is written outside the call's home; without it there is no settings file."""
    home = tmp_path / "codeql-home"
    home.mkdir()
    seen = tmp_path / "seen"
    (home / "codeql").write_text(_FAKE_CODEQL.replace('  database)\n', f'  database)\n    cat "$HOME/.m2/settings.xml" > {seen} 2>/dev/null || : > {seen}\n'))
    (home / "codeql").chmod(0o755)
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.java").write_text("class A {}\n")
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    paths.cache.mkdir(parents=True)
    runner = CodeQLRunner(paths, home, cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    mirror = "https://maven-central.storage-download.googleapis.com/maven2"
    monkeypatch.setenv("LWT_MAVEN_CENTRAL", mirror + "/")
    db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record")))
    settings = seen.read_text()
    assert "<mirrorOf>central</mirrorOf>" in settings and f"<url>{mirror}</url>" in settings
    assert db.meta["maven_mirror"] == mirror + "/" and not list((tmp_path / "scratch").glob("*/.m2"))
    monkeypatch.delenv("LWT_MAVEN_CENTRAL")
    (src / "B.java").write_text("class B {}\n")
    db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record")))
    assert seen.read_text() == "" and "maven_mirror" not in db.meta


def _stand_in_central(root, monkeypatch):
    """An HTTP server with Maven Central's layout over ROOT, logging each requested path."""
    import functools
    import http.server
    import threading
    seen = []

    class Mirror(http.server.SimpleHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            super().do_GET()

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Mirror, directory=str(root)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


@pytest.mark.codeql
def test_an_import_resolved_through_the_package_index_comes_from_the_mirror(runner, tmp_path, monkeypatch):
    """Review MIRROR-001, with CodeQL itself: a tree without a build file imports com.google.gson, which the
    extractor's package index maps to com.google.code.gson:gson:2.10.1. With $LWT_MAVEN_CENTRAL naming a local
    stand-in that serves a small jar under that coordinate, the extractor's own resolver fetches it from the stand-in
    (it reads the private user.home's settings only through SEMMLE_JAVA_EXTRACTOR_JVM_ARGS), and the call binds to it."""
    import hashlib
    import subprocess
    import zipfile
    classes = tmp_path / "classes"
    lib = tmp_path / "lib" / "com" / "google" / "gson"
    lib.mkdir(parents=True)
    (lib / "Gson.java").write_text("package com.google.gson;\npublic class Gson { public String toJson(Object o) "
                                   "{ return \"\"; } }\n")
    subprocess.run(["javac", "--release", "8", "-d", str(classes), str(lib / "Gson.java")], check=True,
                   capture_output=True)
    mirror = tmp_path / "mirror"
    art = mirror / "com" / "google" / "code" / "gson" / "gson" / "2.10.1"
    art.mkdir(parents=True)
    with zipfile.ZipFile(art / "gson-2.10.1.jar", "w") as z:
        z.write(classes / "com" / "google" / "gson" / "Gson.class", "com/google/gson/Gson.class")
    (art / "gson-2.10.1.pom").write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>'
        "com.google.code.gson</groupId><artifactId>gson</artifactId><version>2.10.1</version></project>\n")
    for f in list(art.iterdir()):
        for algo in ("sha1", "md5"):
            (art / f"{f.name}.{algo}").write_text(hashlib.new(algo, f.read_bytes()).hexdigest())
    server, seen = _stand_in_central(mirror, monkeypatch)
    try:
        monkeypatch.setenv("LWT_MAVEN_CENTRAL", f"http://127.0.0.1:{server.server_port}")
        src = tmp_path / "src"
        (src / "app").mkdir(parents=True)
        (src / "app" / "A.java").write_text("package app;\nimport com.google.gson.Gson;\n"
                                            "public class A { String f(Object o) { return new Gson().toJson(o); } }\n")
        db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record"),
                                          build_recipe={"dependency_network": "maven-central", "runner": "host"}))
    finally:
        server.shutdown()
    assert "/com/google/code/gson/gson/2.10.1/gson-2.10.1.jar" in seen, seen        # fetched from the stand-in
    pack = tmp_path / "q"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: lwt/mirror-test\nversion: 0.0.1\ndependencies:\n  codeql/java-all: \"*\"\n")
    query = pack / "bound.ql"
    query.write_text("/**\n * @kind problem\n * @id lwt/mirror-test\n * @problem.severity recommendation\n */\n"
                     "import java\nfrom MethodCall c\nwhere c.getMethod().hasName(\"toJson\") and\n"
                     "  c.getMethod().getDeclaringType().hasQualifiedName(\"com.google.gson\", \"Gson\")\n"
                     "select c, \"bound\"\n")
    assert runner.analyze(db, query).num_results == 1                                  # the call binds to the jar


def test_a_maven_wrapper_on_central_gets_its_distribution_from_the_mirror(tmp_path, monkeypatch):
    """Review MIRROR-002 (Kubernetes' tree): a takari Maven wrapper downloads its Maven distribution from Central
    itself, past any settings mirror. With $LWT_MAVEN_CENTRAL set, the build finds that distribution already
    installed, from the mirror and checked against its .sha1, where the wrapper looks for it (its base-32 MD5 path,
    checked against Java's BigInteger), under a MAVEN_USER_HOME of its own; a checksum that does not match is refused."""
    import hashlib
    import io
    import zipfile
    from lwt.codeql_runner import wrapper_dist_dir
    url = "https://repo1.maven.org/maven2/org/apache/maven/apache-maven/3.5.0/apache-maven-3.5.0-bin.zip"
    assert wrapper_dist_dir(tmp_path, url).name == "6ps54u5pnnbbpr6ds9rppcc7iv"       # java's BigInteger.toString(32)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("apache-maven-3.5.0/bin/mvn")
        info.external_attr = 0o755 << 16
        z.writestr(info, "#!/bin/sh\n")
    mirror = tmp_path / "mirror"
    art = mirror / "org" / "apache" / "maven" / "apache-maven" / "3.5.0"
    art.mkdir(parents=True)
    (art / "apache-maven-3.5.0-bin.zip").write_bytes(buf.getvalue())
    (art / "apache-maven-3.5.0-bin.zip.sha1").write_text(hashlib.sha1(buf.getvalue()).hexdigest())
    server, seen = _stand_in_central(mirror, monkeypatch)
    home = tmp_path / "codeql-home"
    home.mkdir()
    probe = tmp_path / "probe"
    (home / "codeql").write_text(_FAKE_CODEQL.replace('  database)\n', f'  database)\n    echo "$MAVEN_USER_HOME|$MVNW_REPOURL" > {probe}\n'))
    (home / "codeql").chmod(0o755)
    src = tmp_path / "src"
    (src / ".mvn" / "wrapper").mkdir(parents=True)
    (src / ".mvn" / "wrapper" / "maven-wrapper.properties").write_text(f"distributionUrl={url.replace(':', chr(92) + ':', 1)}\n")
    (src / "A.java").write_text("class A {}\n")
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    paths.cache.mkdir(parents=True)
    runner = CodeQLRunner(paths, home, cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        monkeypatch.setenv("LWT_MAVEN_CENTRAL", base)
        db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record")))
        dist = wrapper_dist_dir(runner.wrapper_home, url)
        assert probe.read_text().strip() == f"{runner.wrapper_home}|{base}"
        assert (dist / "apache-maven-3.5.0-bin.zip").read_bytes() == buf.getvalue()
        assert os.access(dist / "apache-maven-3.5.0" / "bin" / "mvn", os.X_OK)
        assert db.meta["maven_wrapper"]["from"] == base + url[len("https://repo1.maven.org/maven2"):]
        assert seen == ["/org/apache/maven/apache-maven/3.5.0/apache-maven-3.5.0-bin.zip",
                        "/org/apache/maven/apache-maven/3.5.0/apache-maven-3.5.0-bin.zip.sha1"]
        (src / "B.java").write_text("class B {}\n")                       # installed once: no second download
        runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record")))
        assert len(seen) == 2
        shutil.rmtree(dist)
        (art / "apache-maven-3.5.0-bin.zip.sha1").write_text("0" * 40)
        (src / "C.java").write_text("class C {}\n")
        with pytest.raises(CodeQLError, match="checksum"):
            runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record")))
    finally:
        server.shutdown()
