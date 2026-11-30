"""The pinned agent CLIs can be rebuilt from their official release artifacts (review S1-011)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from lwt.config import load_harness_lock

CLIS = load_harness_lock()["clis"]


def _verify_only(repo_root: Path, data_root: Path, home: Path) -> subprocess.CompletedProcess:
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LWT_DATA_ROOT": str(data_root)}
    return subprocess.run(["bash", str(repo_root / "scripts" / "provision_cli.sh"), "--verify-only"], env=env,
                          capture_output=True, text=True, timeout=300)


def test_every_pinned_cli_names_its_official_artifact():
    for name, cli in CLIS.items():
        src = cli["source"]
        assert src["url"].startswith("https://"), name
        assert len(src["sha256"]) == 64 and set(src["sha256"]) <= set("0123456789abcdef"), name
        assert src["format"] in ("binary", "tar.gz"), name
        assert set(src["members"]) == set(cli["files"]), name   # every pinned file comes from the artifact


def test_installed_clis_verify_offline_and_write_nothing(repo_root, data_root, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    proc = _verify_only(repo_root, data_root, home)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.count(": OK") == len(CLIS)
    assert list(home.iterdir()) == []


def test_verify_only_fails_closed_without_an_installation(repo_root, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    empty_root = tmp_path / "data"
    empty_root.mkdir()
    proc = _verify_only(repo_root, empty_root, home)
    assert proc.returncode != 0 and "differ from the lock" in proc.stderr
    assert list(empty_root.iterdir()) == [] and list(home.iterdir()) == []
