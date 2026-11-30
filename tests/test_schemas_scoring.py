"""Records, label-leak checks, and scoring rules (handoff §9, §10, §14, §17)."""

from __future__ import annotations

import pytest

from lwt.schemas import (ALLOWED_SUPPORT, AdmissionState, BillingChannel, ChallengePrivate, ChallengePublic,
                         ComponentRecord, Condition, ErrorKind, Prediction, PredictionKind, Role, RunManifest,
                         SchemaError, TargetLabel, TaskManifest, are_independent_replicates, check_resume,
                         is_well_formed_cve_id, label_leaks)
from lwt.scoring import score


def _task(**kw) -> TaskManifest:
    base = dict(task_id="t1", repository="codehaus-plexus/plexus-archiver", vulnerable_rev="b9f9a42",
                fixed_rev="f8f4233", origin_group="zipslip-2018", related_group="codehaus-plexus",
                mechanism="java_zip_slip", language="java", split="dev", role=Role.DEVELOPMENT,
                cve_id="CVE-2018-1002200", allowed_support=("fix_diff", "vulnerable_db"))
    base.update(kw)
    return TaskManifest(**base)


@pytest.mark.parametrize("cve", ["CVE-0000-0000", "CVE-2024-0000", "CVE-XXXX-1234", "CVE-2024-12", "TBD", "", None])
def test_placeholder_or_malformed_cve_ids_are_rejected(cve):
    assert not is_well_formed_cve_id(cve)


def test_placeholder_cve_fails_live_validation():
    with pytest.raises(SchemaError):
        _task(cve_id="CVE-0000-0000").validate_for_live({"CVE-2018-1002200"})


def test_unregistered_cve_fails_live_validation():
    with pytest.raises(SchemaError, match="registry"):
        _task(cve_id="CVE-2024-31337").validate_for_live({"CVE-2018-1002200"})


def test_registered_cve_passes_live_validation():
    _task().validate_for_live({"CVE-2018-1002200"})


def test_fixture_task_is_valid_without_registry():
    t = _task(cve_id=None, fixture_id="FIX-PT-MIN-001")
    t.validate_for_live(set())


def test_unknown_support_item_is_rejected():
    with pytest.raises(SchemaError, match="allowed_support"):
        _task(allowed_support=("fix_diff", "hidden_labels")).validate()


@pytest.mark.parametrize("name", ["safe_case", "SafeCase.java", "cases/vulnerable/A.java", "patched-01",
                                  "challenge_fixed", "expectedOutput"])
def test_label_bearing_names_are_caught(name):
    assert label_leaks([name]) == [name]


@pytest.mark.parametrize("name", ["c-7f3a9e", "src/main/java/org/acme/Unzipper.java", "T07"])
def test_neutral_names_pass(name):
    assert label_leaks([name]) == []


def test_challenge_public_leak_check_covers_ids_and_files():
    pub = ChallengePublic(challenge_id="c-1", origin_task="t1", source_hash="s", variant_hash="v",
                          allowed_files=("src/A.java", "notes/safe_variant.txt"), transformation_family="T01",
                          validity_status="valid")
    assert pub.leak_check() == ["notes/safe_variant.txt"]


def _label(cid, target, *, status="reviewed", role="final_evaluation"):
    return ChallengePrivate(challenge_id=cid, target_label=target, specification="s", assumptions=(),
                            evidence_provenance="p", target_matcher={}, evaluation_role=role,
                            review_status=status)


def test_errors_on_negatives_are_not_true_negatives():
    labels = {"n1": _label("n1", TargetLabel.TARGET_NEGATIVE), "n2": _label("n2", TargetLabel.TARGET_NEGATIVE)}
    preds = {"n1": Prediction("r", "n1", PredictionKind.ERROR_OR_NO_ARTIFACT, ErrorKind.COMPILE),
             "n2": Prediction("r", "n2", PredictionKind.NEGATIVE)}
    s = score(preds, labels)
    assert (s.tn, s.errors_on_negative, s.n_negative) == (1, 1, 2)
    assert s.specificity_end_to_end == 0.5
    assert s.false_positive_rate_valid == 0.0


def test_missing_prediction_counts_as_error_not_negative():
    labels = {"n1": _label("n1", TargetLabel.TARGET_NEGATIVE)}
    s = score({}, labels)
    assert (s.tn, s.errors_on_negative, s.missing_prediction) == (0, 1, 1)


def test_pending_and_unknown_labels_are_excluded_from_accuracy():
    labels = {"p1": _label("p1", TargetLabel.VULNERABLE, status="pending"),
              "u1": _label("u1", TargetLabel.UNKNOWN),
              "v1": _label("v1", TargetLabel.VULNERABLE)}
    preds = {cid: Prediction("r", cid, PredictionKind.POSITIVE) for cid in labels}
    s = score(preds, labels)
    assert (s.n_positive, s.tp, s.excluded_unscorable) == (1, 1, 2)


def test_developmental_labels_never_enter_final_scores():
    labels = {"d1": _label("d1", TargetLabel.VULNERABLE, role="developmental")}
    s = score({"d1": Prediction("r", "d1", PredictionKind.POSITIVE)}, labels)
    assert s.n_positive == 0


def test_prediction_requires_error_kind_iff_error():
    with pytest.raises(SchemaError):
        Prediction("r", "c", PredictionKind.ERROR_OR_NO_ARTIFACT)
    with pytest.raises(SchemaError):
        Prediction("r", "c", PredictionKind.POSITIVE, ErrorKind.COMPILE)


def _run(**kw) -> RunManifest:
    base = dict(run_id="r1", task_id="t1", condition=Condition.Q, replicate_id=1, task_order=0,
                harness="claude-code", harness_version="2.1.322", harness_sha256="x",
                requested_model="claude-sonnet-5-5", billing_channel=BillingChannel.SUBSCRIPTION,
                source_hash="s", config_hash="c", prompt_hashes={}, allowed_support=("fix_diff",),
                budgets={}, inference_settings={})
    base.update(kw)
    return RunManifest(**base)


def test_memory_conditions_require_and_others_forbid_a_library():
    assert _run(condition=Condition.RM).problems()
    assert not _run(condition=Condition.RM, frozen_library_snapshot="lib@abc").problems()
    assert _run(condition=Condition.Q, frozen_library_snapshot="lib@abc").problems()


def test_resume_is_distinguished_from_an_independent_replicate():
    original = _run()
    resumed = _run(run_id="r1b", resume_of="r1")
    check_resume(original, resumed)
    assert not are_independent_replicates(original, resumed)
    replicate = _run(run_id="r2", replicate_id=2)
    assert are_independent_replicates(original, replicate)
    with pytest.raises(SchemaError):
        check_resume(original, _run(run_id="r1c", resume_of="r1", replicate_id=2))


def test_allowed_support_is_qs_plus_the_conditions_own_inputs():   # STAGE5_DESIGN §8.3
    q = set(ALLOWED_SUPPORT[Condition.Q])
    assert not q & {"memory_library", "developmental_labels"}
    assert {c: set(s) - q for c, s in ALLOWED_SUPPORT.items()} == {
        Condition.Q: set(), Condition.R: {"developmental_labels"}, Condition.M: {"memory_library"},
        **{c: {"memory_library", "developmental_labels"} for c in (Condition.RM, Condition.VS, Condition.RM_RANDOM)}}
    for condition, support in ALLOWED_SUPPORT.items():      # the library goes exactly where a snapshot must
        snapshot = "lib@abc" if "memory_library" in support else None
        assert not _run(condition=condition, allowed_support=support, frozen_library_snapshot=snapshot).problems()


def test_component_evidence_is_never_a_final_family():   # STAGE5_DESIGN §2.4
    def record(*kinds):
        return ComponentRecord("C-3f9a2c1d", 1, "barrier", "predicate isContainmentGuarded(DataFlow::Node node)",
                               "code", "hash", (), ("CVE-2018-1002200",), "m", ("recognition/1",),
                               tuple({"case": f"c{i}", "kind": k} for i, k in enumerate(kinds)), (), (),
                               AdmissionState.RAW_ADMITTED)

    assert record("reference", "probe", "developmental").parent is None
    with pytest.raises(SchemaError, match="final"):
        record("reference", "final")
