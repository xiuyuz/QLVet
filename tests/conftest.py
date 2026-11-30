from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA_ROOT = str(Path.home() / "qlvet-data")


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def data_root() -> Path:
    return Path(os.environ.get("LWT_DATA_ROOT", DEFAULT_DATA_ROOT))


@pytest.fixture(scope="session")
def provenance(repo_root: Path) -> dict:
    return json.loads((repo_root / "upstream" / "PROVENANCE.json").read_text())


@pytest.fixture(scope="session")
def codeql_home(data_root: Path, provenance: dict) -> Path:
    version = provenance["codeql"]["cli_version"]
    return data_root / "tools" / f"codeql-{version}" / "codeql"


@pytest.fixture(scope="session")
def upstream_prompts(repo_root: Path) -> dict:
    """Upstream's pure Claude and Codex prompt modules, imported from the pinned tree without writing to it."""
    src = str(repo_root / "upstream" / "qlcoder" / "src")
    sys.path.insert(0, src)
    write_bytecode, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        from agent_backends import claude_prompts, codex_prompts
    finally:
        sys.path.remove(src)
        sys.dont_write_bytecode = write_bytecode
    return {"claude": claude_prompts, "codex": codex_prompts}


@pytest.fixture()
def operator_stop():
    """lwt.process.STOP, the operator's stop (review S5-008), cleared again after the test: it is process-wide."""
    from lwt.process import STOP
    STOP.clear()
    yield STOP
    STOP.clear()


# The public release leaves out the development records (the decision log, the stage runbook and protocol, the dry
# runs) and keeps the label registries outside private_evaluation/ (labels/). These tests read them, so they skip without them and
# still run in the development repository.
_NEEDS_DEVELOPMENT_RECORDS = {
    "tests/test_evaluate.py::test_label_views_reproduce_the_published_variant_test",
    "tests/test_evaluate.py::test_the_evaluator_is_deterministic_on_the_recorded_artifacts",
    "tests/test_evaluate.py::test_the_release_counts_only_the_selected_protocol_a_queries",
    "tests/test_evaluate.py::test_a_skipped_replication_subject_leaves_the_model_counts",
    "tests/test_evaluate.py::test_the_manifest_is_what_the_tables_open",
    "tests/test_evaluate.py::test_the_replay_reads_the_pair_labels_from_the_export",
    "tests/test_evaluate.py::test_parity_reads_nothing_of_a_skipped_subject",
    "tests/test_evaluate.py::test_a_registry_only_stand_in_replays_with_the_registry",
    "tests/test_label_check.py::test_the_first_astra_run_on_cve_2022_4244_is_excluded_on_record",
    "tests/test_reference_rule.py::test_the_twin_labels_are_the_protocols_copies",
    "tests/test_stage6_freeze_manifest.py::test_the_dry_runs_on_this_machine",
    "tests/test_stage6_freeze_manifest.py::test_the_record_before_scoring_pins_the_amendments_their_reviews_and_the_decision",
    "tests/test_stage6_freeze_manifest.py::test_the_record_before_scoring_pins_an_assembled_export",
    "tests/test_stage6_target.py::test_the_runbook_prepares_labels_from_launch_and_scores_only_after_assembly_and_final_labels",
    "tests/test_stage6_target.py::test_the_runbooks_own_runner_commands_run_in_its_order_on_synthetic_schedules",
}


def pytest_collection_modifyitems(config, items):
    if (REPO_ROOT / "DECISIONS.md").exists():   # the development repository
        return
    skip = pytest.mark.skip(reason="reads development records or a label registry at its development path, which the public release does not have")
    for item in items:
        if item.nodeid.split("[")[0] in _NEEDS_DEVELOPMENT_RECORDS:
            item.add_marker(skip)
