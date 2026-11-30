"""The scratch scripts of Section 6 vendored on course-release-v2 (scripts/vendored.json).

- The record names exactly the three vendored scripts, and each is byte-identical to its source commit:
  `git hash-object --no-filters` recomputes the recorded blob from the file alone, outside any repository, so the check
  needs no git history; the SHA-256 is checked too.
- Every `lwt` name that a vendored file imports exists in this tree's `lwt`.
- scripts/stage6_v3_proto_replay.py imports the vendored harness from its own folder and sets it up as before, with no
  git repository reachable and nothing written under the data root: the output base, the swaps and ladders, the whole
  table and headline rows, and the arms it passes to `compare` (seen by a stub comparator, so no label is read).
- The vendored sensitivity driver passes its own location check here and prints its usage.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from lwt.config import REPO_ROOT

VENDORED = ("scripts/criterion_sensitivity.py", "scripts/stage6_union_explore.py", "scripts/stage6_v2_replay.py")
RECORD = json.loads((REPO_ROOT / "scripts" / "vendored.json").read_text())["files"]
SCRIPTS, WRAPPER = REPO_ROOT / "scripts", REPO_ROOT / "scripts" / "stage6_v3_proto_replay.py"
TABLE_ARMS = ["original", "none", "builtin", "learned", "hand_written", "union", "scoped_union", "scoped_union_top1",
              "v2", "v2_top1", "gated_builtin"]
HEADLINE = ["original", "gated_builtin", "v2", "v2_top1", "scoped_union", "scoped_union_top1", "union", "builtin",
            "none"]


def _no_git(tmp_path: Path, **extra: str) -> dict:
    """The environment with GIT_DIR naming no repository, so that any git command that needs one fails."""
    return {**os.environ, "GIT_DIR": str(tmp_path / "no-repository"), "PYTHONDONTWRITEBYTECODE": "1", **extra}


def _python(code: str, tmp_path: Path, data: Path, **extra: str) -> subprocess.CompletedProcess:
    """CODE in a fresh interpreter, outside the repository, with this tree's `lwt`, DATA as the data root and no git;
    LWT_COMPARE_ARMS only as EXTRA gives it."""
    env = _no_git(tmp_path, PYTHONPATH=str(REPO_ROOT / "src"), LWT_DATA_ROOT=str(data), **extra)
    if "LWT_COMPARE_ARMS" not in extra:
        env.pop("LWT_COMPARE_ARMS", None)
    return subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, env=env)


def test_the_record_names_exactly_the_vendored_scripts() -> None:
    assert sorted(RECORD) == list(VENDORED)


@pytest.mark.parametrize("path", VENDORED)
def test_each_vendored_file_has_its_recorded_blob_and_sha256(path: str, tmp_path: Path) -> None:
    assert path in RECORD, f"{path} is not in scripts/vendored.json"
    file, rec = REPO_ROOT / path, RECORD[path]
    blob = subprocess.run(["git", "hash-object", "--no-filters", str(file)], cwd=tmp_path, env=_no_git(tmp_path),
                          capture_output=True, text=True, check=True).stdout.strip()
    assert blob == rec["blob"]
    assert hashlib.sha256(file.read_bytes()).hexdigest() == rec["sha256"]
    assert path == rec["source_path"]                    # at the path it had in its source commit


def _lwt_imports(path: Path) -> set[tuple[str, str | None]]:
    """(module, name) for each `from lwt.X import name`, `from lwt import X` and `import lwt.X` in PATH, at any depth."""
    out: set[tuple[str, str | None]] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "lwt":
            out |= {(node.module, a.name) for a in node.names}
        elif isinstance(node, ast.Import):
            out |= {(a.name, None) for a in node.names if a.name.split(".")[0] == "lwt"}
    return out


@pytest.mark.parametrize("path", VENDORED)
def test_every_lwt_name_a_vendored_file_imports_exists_here(path: str) -> None:
    names = _lwt_imports(REPO_ROOT / path)
    assert names
    missing = []
    for module, name in sorted(names, key=str):
        mod = importlib.import_module(module)
        if name is None or hasattr(mod, name):
            continue
        try:
            importlib.import_module(f"{module}.{name}")         # `from lwt import memory`: a submodule
        except ModuleNotFoundError:
            missing.append(f"{module}.{name}")
    assert missing == []


# The wrapper's main, run with --help: it imports and patches the harness, whose own argparse then prints and exits.
RUN_WRAPPER = "\n".join([
    "import importlib.util, sys",
    f"spec = importlib.util.spec_from_file_location('wrapper', {str(WRAPPER)!r})",
    "wrapper = importlib.util.module_from_spec(spec)",
    "spec.loader.exec_module(wrapper)",
    "sys.argv = ['stage6_v3_proto_replay.py', '--help']",
    "try:",
    "    status = wrapper.main()",
    "except SystemExit as e:",
    "    status = e.code",
])


def test_the_replay_wrapper_sets_up_the_vendored_harness_without_git(tmp_path: Path) -> None:
    data = tmp_path / "data-root"
    data.mkdir()
    code = "\n".join([
        RUN_WRAPPER,
        "import json",
        "replay = sys.modules['stage6_v2_replay']",
        "from lwt.config import LwtPaths",
        "from lwt.stage6_records import EXTENSIONS, LADDERS",
        "print(json.dumps({'status': status, 'file': replay.__file__, 'base': str(replay.base(LwtPaths.from_env())),",
        "                  'swaps': replay.SWAPS is EXTENSIONS, 'ladders': replay.LADDER_NAMES == tuple(LADDERS),",
        "                  'table': list(replay.TABLE_ARMS), 'headline': list(replay.HEADLINE)}))",
    ])
    out = _python(code, tmp_path, data)
    assert out.returncode == 0, out.stderr
    rec = json.loads(out.stdout.strip().splitlines()[-1])
    assert rec["status"] == 0 and "scale-select" in out.stdout            # the harness's own argparse ran
    assert Path(rec["file"]) == SCRIPTS / "stage6_v2_replay.py"             # imported by the wrapper, from scripts/
    assert rec["base"] == str(data / "data" / "stage6-v3-proto")
    assert rec["swaps"] and rec["ladders"]
    assert rec["table"] == TABLE_ARMS
    assert rec["headline"] == HEADLINE
    assert list(data.iterdir()) == []                                     # no harness copy, nothing else


@pytest.mark.parametrize("override, arms", [(None, ["scoped_union", "union", "v2"]),
                                            ("scoped_union,v2", ["scoped_union", "v2"])])
def test_the_replay_wrapper_passes_its_arms_to_compare(override: str | None, arms: list[str], tmp_path: Path) -> None:
    """A stub comparator stands in for the harness's before the wrapper wraps it; the wrapper's compare must call it
    with the default arms, or with those of LWT_COMPARE_ARMS."""
    data = tmp_path / "data-root"
    data.mkdir()
    code = "\n".join([
        "import json, sys",
        f"sys.path.insert(0, {str(SCRIPTS)!r})",
        "import stage6_v2_replay as harness",
        "seen = []",
        "harness.compare = lambda p, bundle, arms=('not passed',): seen.append([p, bundle, list(arms)]) or {}",
        RUN_WRAPPER,
        "assert sys.modules['stage6_v2_replay'] is harness and status == 0",
        "harness.compare('PATHS', 'export')",
        "print(json.dumps(seen))",
    ])
    out = _python(code, tmp_path, data, **({"LWT_COMPARE_ARMS": override} if override else {}))
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout.strip().splitlines()[-1]) == [["PATHS", "export", arms]]


def test_the_vendored_sensitivity_driver_passes_its_location_check_here(tmp_path: Path) -> None:
    out = subprocess.run([sys.executable, str(SCRIPTS / "criterion_sensitivity.py")], cwd=tmp_path,
                         capture_output=True, text=True,
                         env=_no_git(tmp_path, PYTHONPATH=str(REPO_ROOT / "src"), LWT_DATA_ROOT=str(tmp_path)))
    assert out.returncode == 1                                            # no step named: its usage
    assert out.stderr.startswith("Scratch (branch crit-sens-scratch)")
    assert "run with this checkout's lwt" not in out.stderr
