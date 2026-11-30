"""Stage 0: the pinned environment is the one recorded in the repo."""

from __future__ import annotations

import importlib.metadata as md
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from lwt.provenance import file_sha256, tree_digest


def test_python_is_project_interpreter(data_root: Path) -> None:
    assert sys.version_info[:3] == (3, 11, 18)
    assert Path(sys.prefix).resolve() == (data_root / "venv").resolve(), (
        "tests must run in the project env (source scripts/env.sh), "
        f"not {sys.prefix}"
    )


def test_lwt_is_imported_from_this_checkout(repo_root: Path) -> None:
    import lwt
    assert Path(lwt.__file__).resolve().is_relative_to(repo_root / "src")


@pytest.mark.parametrize(
    ("dist", "version"),
    [("chromadb", "1.0.15"), ("chroma-mcp", "0.2.5"), ("mcp", "1.8.1"), ("pandas", "2.3.1"),
     ("pypika", "0.48.9")],
)
def test_upstream_python_pins(dist: str, version: str) -> None:
    assert md.version(dist) == version


def test_vendored_wheels_match_pins(repo_root: Path, provenance: dict) -> None:
    for name, digest in provenance["python"]["vendored_wheels"].items():
        assert file_sha256(repo_root / "vendor" / "wheels" / name) == digest


def test_upstream_qlcoder_is_pristine(repo_root: Path, provenance: dict) -> None:
    recorded = provenance["qlcoder"]["vendored_tree_digest"]
    assert tree_digest(repo_root / "upstream" / "qlcoder") == recorded, (
        "upstream/qlcoder differs from the pinned commit; put adaptations in src/lwt"
    )


def test_tree_digest_rejects_symlinks(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "link").symlink_to("/etc/hostname")
    with pytest.raises(ValueError):
        tree_digest(tmp_path)
    recorded = tree_digest(tmp_path, symlinks="record")
    (tmp_path / "link").unlink()
    (tmp_path / "link").symlink_to("/etc/passwd")
    assert tree_digest(tmp_path, symlinks="record") != recorded


def test_tree_digest_detects_content_change(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("x")
    before = tree_digest(tmp_path)
    (tmp_path / "a.txt").write_text("y")
    assert tree_digest(tmp_path) != before


def test_codeql_cli_matches_pin(codeql_home: Path, provenance: dict) -> None:
    out = subprocess.run(
        [str(codeql_home / "codeql"), "version", "--format=json"],
        check=True, capture_output=True, text=True, timeout=120,
    ).stdout
    info = json.loads(out)
    assert info["version"] == provenance["codeql"]["cli_version"]
    assert info["sha"] == provenance["codeql"]["cli_sha"]


def test_codeql_java_pack_versions_match_pin(codeql_home: Path, provenance: dict) -> None:
    packs = codeql_home / "qlpacks" / "codeql"
    assert sorted(p.name for p in (packs / "java-all").iterdir()) == [provenance["codeql"]["java_all_pack"]]
    assert sorted(p.name for p in (packs / "java-queries").iterdir()) == [provenance["codeql"]["java_queries_pack"]]


@pytest.mark.codeql
def test_codeql_installed_contents_match_verified_archive(codeql_home: Path, provenance: dict) -> None:
    # Detects modified, missing, or extra files anywhere in the installation (review S0-006).
    assert tree_digest(codeql_home.parent, symlinks="record") == provenance["codeql"]["installed_tree_digest"]


def test_codeql_lsp_mcp_install_matches_pin(repo_root: Path, data_root: Path, provenance: dict) -> None:
    pin = provenance["codeql_lsp_mcp"]
    src = data_root / "tools" / "src" / "codeql-lsp-mcp"
    head = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"],
                          check=True, capture_output=True, text=True).stdout.strip()
    assert head == pin["commit"]
    assert file_sha256(src / "package-lock.json") == pin["package_lock_sha256"]
    assert file_sha256(repo_root / pin["package_lock_path"]) == pin["package_lock_sha256"]
    assert file_sha256(src / "node_modules" / ".package-lock.json") == pin["node_modules_lock_sha256"]
    assert tree_digest(src / "node_modules", symlinks="record") == pin["node_modules_tree_digest"]
    assert tree_digest(src / "dist") == pin["dist_tree_digest"]          # every dist file (review S0-001)


def test_node_and_npm_match_pin(provenance: dict) -> None:
    pin = provenance["codeql_lsp_mcp"]
    assert subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip() == pin["node_version"]
    assert subprocess.run(["npm", "--version"], capture_output=True, text=True).stdout.strip() == pin["npm_version"]


@pytest.mark.codeql
def test_codeql_lsp_mcp_starts_and_language_server_works(tmp_path: Path) -> None:
    # Requires the tool list *and* a real compile error from the language server.
    from lwt.mcp_check import EXPECTED_LSP_TOOLS, check_codeql_lsp_mcp
    assert tuple(check_codeql_lsp_mcp(scratch_root=tmp_path)) == EXPECTED_LSP_TOOLS


def test_mcp_check_deadline_survives_a_stalled_partial_line(tmp_path: Path) -> None:
    # A server that writes half a line and stalls must not hang the check (S0-015).
    import subprocess as sp
    import time as _t
    from lwt import mcp_check
    proc = sp.Popen([sys.executable, "-c", "import sys,time; sys.stdout.write('x'); sys.stdout.flush(); time.sleep(30)"],
                    stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0, start_new_session=True)
    try:
        client = mcp_check._Client(proc, _t.monotonic() + 0.5)
        start = _t.monotonic()
        with pytest.raises(TimeoutError):
            client.recv(1)
        assert _t.monotonic() - start < 3
    finally:
        proc.kill()
        proc.wait()


@pytest.mark.codeql
def test_bootstrap_verify_only_passes_and_writes_nothing_to_home(repo_root: Path, data_root: Path, tmp_path: Path) -> None:
    # Read-only verification of every pin; runs where the data root is not
    # writable, e.g. a reviewer's sandbox (review S0-012).
    home = tmp_path / "home"
    home.mkdir()
    env = {"HOME": str(home), "PATH": "/usr/local/bin:/usr/bin:/bin", "LWT_DATA_ROOT": str(data_root),
           "TMPDIR": str(tmp_path)}
    proc = subprocess.run(["bash", str(repo_root / "scripts" / "bootstrap.sh"), "--verify-only"], env=env,
                          capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, proc.stdout[-1000:] + proc.stderr[-2000:]
    assert "verify OK" in proc.stdout
    assert [p.relative_to(home).as_posix() for p in home.rglob("*")] == []


@pytest.mark.codeql
@pytest.mark.skipif(os.environ.get("LWT_RUN_FULL_BOOTSTRAP") != "1",
                    reason="full bootstrap writes the shared data root; set LWT_RUN_FULL_BOOTSTRAP=1 to run")
def test_full_bootstrap_is_idempotent_and_writes_nothing_to_home(repo_root: Path, data_root: Path, tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = {"HOME": str(home), "PATH": "/usr/local/bin:/usr/bin:/bin", "LWT_DATA_ROOT": str(data_root)}
    proc = subprocess.run(["bash", str(repo_root / "scripts" / "bootstrap.sh")], env=env,
                          capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "bootstrap OK" in proc.stdout
    assert [p.relative_to(home).as_posix() for p in home.rglob("*")] == []


# Pattern scanning is a limited check, not proof that no credentials exist
# (review S0-009); see lwt.secretscan.
from lwt.secretscan import file_has_secret as _scan_file


def test_secret_scan_catches_tokens_in_large_files(tmp_path: Path) -> None:
    big = tmp_path / "events.jsonl"
    # Built at runtime so no token-shaped constant lands in bytecode caches.
    fake = "_".join(["github", "pat", "A" * int("40")]).encode()
    with big.open("wb") as f:
        f.write(b"x" * (3 << 20))
        f.write(b'{"t": "' + fake + b'"}')
    assert _scan_file(big)


SNAPSHOT_MANIFEST = ".lwt-snapshot-files"


def _commit_candidates(repo_root: Path) -> list[Path]:
    """Files git would commit: tracked plus untracked-but-not-ignored.

    A review snapshot lists its copied files in .lwt-snapshot-files, and that
    list wins: the reviewer's sandbox may expose an empty .git directory
    (reviews S0-013, S1-013).
    """
    if (repo_root / SNAPSHOT_MANIFEST).is_file():
        out = (repo_root / SNAPSHOT_MANIFEST).read_bytes()
    elif (repo_root / ".git").exists():
        out = subprocess.run(["git", "-C", str(repo_root), "ls-files", "-co", "--exclude-standard", "-z"],
                             capture_output=True, check=True).stdout
    else:
        pytest.fail("neither git metadata nor a snapshot manifest lists the files to scan")
    return [repo_root / p.decode() for p in out.split(b"\0") if p]


def test_no_credentials_committed_to_repo(repo_root: Path) -> None:
    offenders, unreadable = [], []
    for path in _commit_candidates(repo_root):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            if _scan_file(path):
                offenders.append(str(path.relative_to(repo_root)))
        except OSError:
            unreadable.append(str(path.relative_to(repo_root)))
    assert offenders == []
    assert unreadable == []


def test_inventory_handles_empty_selection(repo_root: Path, tmp_path: Path) -> None:
    out = tmp_path / "empty.csv"
    out.write_text("previous content\n")
    proc = subprocess.run([sys.executable, str(repo_root / "scripts" / "inventory_subjects.py"),
                           "--cwe", "999999", "--out", str(out)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert out.read_text().splitlines()[0].startswith("cve_id,")      # header-only, written atomically
    assert len(out.read_text().splitlines()) == 1
