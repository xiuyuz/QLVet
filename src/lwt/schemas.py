"""Records and enums shared across the harness (handoff §9).

Everything an experiment produces is described by these records, so that a
reported number can be traced to pinned program versions, allowed support,
model/harness usage, frozen memory, and evaluator output.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class SchemaError(ValueError):
    """A record violates the schema or a live-run precondition."""


class Role(str, Enum):
    LIBRARY_SOURCE = "library_source"
    DEVELOPMENT = "development"
    COURSE_HOLDOUT = "course_holdout"
    PAPER_HOLDOUT = "paper_holdout"


class Condition(str, Enum):
    S = "S"
    Q = "Q"
    R = "R"
    M = "M"
    RM = "RM"
    VS = "VS"
    RM_RANDOM = "RM_RANDOM"


class PredictionKind(str, Enum):
    POSITIVE = "positive"
    NEGATIVE = "negative"
    ERROR_OR_NO_ARTIFACT = "error_or_no_artifact"


class ErrorKind(str, Enum):
    # Handoff §9.
    BUILD = "build"
    EXTRACTION = "extraction"
    SYNTHESIS = "synthesis"
    COMPILE = "compile"
    QUERY_TIMEOUT = "query_timeout"
    BUDGET = "budget"
    ORACLE_UNKNOWN = "oracle_unknown"
    SCHEMA = "schema"
    ISOLATION_VIOLATION = "isolation_violation"
    # Additions (DECISIONS D-014): CLI/harness failures and subscription rate
    # limits are neither synthesis failures nor budget exhaustion.
    HARNESS = "harness"
    RATE_LIMITED = "rate_limited"


class TargetLabel(str, Enum):
    VULNERABLE = "vulnerable"
    TARGET_NEGATIVE = "target_negative"
    UNKNOWN = "unknown"


class Applicability(str, Enum):
    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    UNKNOWN = "unknown"


class AdmissionState(str, Enum):
    CANDIDATE = "candidate"
    RAW_ADMITTED = "raw_admitted"
    EVIDENCE_ADMITTED = "evidence_admitted"
    REJECTED = "rejected"
    SUPERSEDED = "superseded"


class BillingChannel(str, Enum):
    SUBSCRIPTION = "subscription"
    API = "api"


class TerminalStatus(str, Enum):
    COMPLETED = "completed"
    ERROR = "error"


# --------------------------------------------------------------------------
# Identifiers

CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
FIXTURE_RE = re.compile(r"^FIX-[A-Z0-9]+(?:-[A-Z0-9]+)*$")


def is_well_formed_cve_id(value: str | None) -> bool:
    """Syntactic check plus rejection of obvious placeholders.

    Well-formedness is necessary but not sufficient for live runs: those also
    require membership in the subject registry (``validate_for_live``).
    """
    m = CVE_RE.match(value or "")
    if not m:
        return False
    year, number = int(m.group(1)), m.group(2)
    if year < 1999 or year > 2100:
        return False
    if set(number) == {"0"}:
        return False
    return True


# Support items a synthesis run may be given (handoff §13 B). Anything else is
# rejected so that a typo cannot silently widen or narrow the support.
ALLOWED_SUPPORT_ITEMS = frozenset({
    "cve_description",
    "fix_diff",
    "vulnerable_source",
    "fixed_source",
    "vulnerable_db",
    "fixed_db",
    "reference_feedback",     # QLCoder's reference-pair feedback (target coverage)
    "phase2_ast",             # frozen Phase 2 AST output for this CVE
    "codeql_corpus",          # frozen docs/CWE/local-query retrieval snapshot
    "memory_library",         # frozen component library (M, RM, VS, RM_RANDOM)
    "developmental_labels",   # selected developmental challenge labels (R, RM, VS, RM_RANDOM)
})

# What each synthesis condition's run is given (docs/STAGE5_DESIGN.md §8.3): Q's support, plus the memory
# library and the developmental labels where the condition has them.
_Q_SUPPORT = ("cve_description", "fix_diff", "vulnerable_db", "fixed_db", "reference_feedback", "phase2_ast",
              "codeql_corpus")
ALLOWED_SUPPORT: dict[Condition, tuple[str, ...]] = {
    Condition.Q: _Q_SUPPORT,
    Condition.R: (*_Q_SUPPORT, "developmental_labels"),
    Condition.M: (*_Q_SUPPORT, "memory_library"),
    **{c: (*_Q_SUPPORT, "memory_library", "developmental_labels")
       for c in (Condition.RM, Condition.VS, Condition.RM_RANDOM)},
}


# --------------------------------------------------------------------------
# Task manifests

@dataclass(frozen=True)
class TaskManifest:
    task_id: str
    repository: str
    vulnerable_rev: str
    fixed_rev: str
    origin_group: str
    related_group: str
    mechanism: str
    language: str
    split: str
    role: Role
    cve_id: str | None = None
    fixture_id: str | None = None
    allowed_support: tuple[str, ...] = ()
    build_recipe: Mapping[str, Any] = field(default_factory=dict)
    db_identity: Mapping[str, str] = field(default_factory=dict)
    private_annotation_ref: str | None = None
    label_provenance: str = ""
    review_status: str = "pending"
    exclusions: tuple[str, ...] = ()
    license_notes: str = ""

    def problems(self) -> list[str]:
        out: list[str] = []
        if bool(self.cve_id) == bool(self.fixture_id):
            out.append("exactly one of cve_id or fixture_id must be set")
        if self.cve_id and not is_well_formed_cve_id(self.cve_id):
            out.append(f"malformed or placeholder CVE id: {self.cve_id!r}")
        if self.fixture_id and not FIXTURE_RE.match(self.fixture_id):
            out.append(f"malformed fixture id: {self.fixture_id!r}")
        if not isinstance(self.role, Role):
            out.append(f"role must be a Role, got {self.role!r}")
        unknown = set(self.allowed_support) - ALLOWED_SUPPORT_ITEMS
        if unknown:
            out.append(f"unknown allowed_support items: {sorted(unknown)}")
        for name in ("task_id", "repository", "vulnerable_rev", "fixed_rev", "origin_group",
                     "related_group", "mechanism", "language", "split"):
            if not getattr(self, name):
                out.append(f"{name} is empty")
        return out

    def validate(self) -> None:
        problems = self.problems()
        if problems:
            raise SchemaError(f"{self.task_id}: " + "; ".join(problems))

    def validate_for_live(self, known_cve_ids: Iterable[str]) -> None:
        """Live (model-backed) runs need a real, registered subject.

        Placeholder or unregistered CVE ids fail (handoff §9). Fixtures are
        allowed for plumbing runs; they never support accuracy claims.
        """
        self.validate()
        if self.cve_id and self.cve_id not in set(known_cve_ids):
            raise SchemaError(f"{self.task_id}: CVE {self.cve_id} is not in the subject registry")


# --------------------------------------------------------------------------
# Challenges

# Label-bearing words that must not appear in anything an agent sees about a
# challenge: identifiers, file and directory names (handoff §9).
LABEL_TOKENS = frozenset({
    "safe", "unsafe", "secure", "insecure", "vuln", "vulnerable", "vulnerability",
    "fixed", "fix", "patched", "patch", "benign", "malicious", "exploit",
    "positive", "negative", "good", "bad", "sanitized", "unsanitized",
    "label", "expected", "answer", "groundtruth", "truth", "cve",
})
_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])")


def label_leaks(names: Iterable[str]) -> list[str]:
    """Return the names that contain a label-bearing token.

    Tokenizes on non-alphanumerics and camelCase boundaries, so ``safe_case``,
    ``SafeCase`` and ``cases/vulnerable/A.java`` are all caught.
    """
    leaks = []
    for name in names:
        tokens = {t.lower() for t in _TOKEN_SPLIT.split(name) if t}
        if tokens & LABEL_TOKENS:
            leaks.append(name)
    return leaks


@dataclass(frozen=True)
class ChallengePublic:
    challenge_id: str            # opaque; must not encode the label
    origin_task: str
    source_hash: str
    variant_hash: str
    allowed_files: tuple[str, ...]
    transformation_family: str   # neutral family name, e.g. "T07"
    validity_status: str
    acquisition_cost: Mapping[str, Any] = field(default_factory=dict)

    def leak_check(self) -> list[str]:
        return label_leaks([self.challenge_id, self.transformation_family, *self.allowed_files])


@dataclass(frozen=True)
class ChallengePrivate:
    challenge_id: str
    target_label: TargetLabel
    specification: str
    assumptions: tuple[str, ...]
    evidence_provenance: str
    target_matcher: Mapping[str, Any]
    evaluation_role: str         # "developmental" | "final_evaluation"
    component_relation_label: str | None = None
    reviewer: str | None = None
    review_status: str = "pending"   # "pending" | "reviewed" | "disputed"

    def is_scorable(self) -> bool:
        """Pending, disputed, or unknown labels never support accuracy claims."""
        return self.review_status == "reviewed" and self.target_label is not TargetLabel.UNKNOWN


# --------------------------------------------------------------------------
# Components

EVIDENCE_KINDS = ("reference", "probe", "developmental")   # never a final family (STAGE5_DESIGN §2.4)


@dataclass(frozen=True)
class ComponentRecord:
    """One immutable version of a library component (docs/STAGE5_DESIGN.md §2.3). Its import, adaptation and
    actual use are events keyed by component_id@version, since a version never changes."""
    component_id: str
    version: int
    kind: str                                    # e.g. "barrier"
    interface: str                               # e.g. "predicate isContainmentGuarded(DataFlow::Node node)"
    code: str
    code_hash: str
    dependencies: tuple[str, ...]
    origin_tasks: tuple[str, ...]
    builder_model: str
    applicability_conditions: tuple[str, ...]
    supporting_evidence: tuple[Mapping[str, Any], ...]      # one entry per case (§2.4)
    contradicting_evidence: tuple[Mapping[str, Any], ...]   # its own and its parent chain's counterexamples
    unresolved_assumptions: tuple[str, ...]
    admission_status: AdmissionState
    construction_cost: Mapping[str, Any] = field(default_factory=dict)
    method: str = ""                             # "raw" | "RM" | "RM_RANDOM" | "VS"
    parent: str | None = None                    # "C-…@vN", the version this one was made from
    module: str = ""                             # the library's module name, e.g. "ContainmentGuard"
    mechanism: str = ""                          # e.g. "java_cwe_022_path_traversal"
    language: str = ""
    api_terms: tuple[str, ...] = ()              # retrieval terms: the APIs its code matches
    scope: tuple[str, ...] = ()                  # the protection forms with load-bearing support
    exclusions: tuple[str, ...] = ()             # the protection forms it still misjudges
    why: tuple[str, ...] = ()                    # the decision's reasons, "engineering: …" or "evidence: …"
    provenance: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        kinds = {str(e.get("kind")) for e in (*self.supporting_evidence, *self.contradicting_evidence)}
        if not kinds <= set(EVIDENCE_KINDS):
            raise SchemaError(f"{self.component_id}@v{self.version}: evidence of kind "
                              f"{sorted(kinds - set(EVIDENCE_KINDS))}; only {list(EVIDENCE_KINDS)} can be evidence")


# --------------------------------------------------------------------------
# Runs and predictions

@dataclass(frozen=True)
class RunManifest:
    run_id: str
    task_id: str
    condition: Condition
    replicate_id: int
    task_order: int
    harness: str
    harness_version: str
    harness_sha256: str
    requested_model: str
    billing_channel: BillingChannel
    source_hash: str
    config_hash: str
    prompt_hashes: Mapping[str, str]
    allowed_support: tuple[str, ...]
    budgets: Mapping[str, Any]
    inference_settings: Mapping[str, Any]
    frozen_library_snapshot: str | None = None
    retrieval_snapshot: str | None = None
    resume_of: str | None = None
    evaluator_version: str = ""
    artifact_refs: Mapping[str, str] = field(default_factory=dict)
    terminal_status: TerminalStatus | None = None
    error_kind: ErrorKind | None = None

    def problems(self) -> list[str]:
        out = []
        unknown = set(self.allowed_support) - ALLOWED_SUPPORT_ITEMS
        if unknown:
            out.append(f"unknown allowed_support items: {sorted(unknown)}")
        if self.terminal_status is TerminalStatus.ERROR and self.error_kind is None:
            out.append("terminal_status=error requires error_kind")
        if self.terminal_status is TerminalStatus.COMPLETED and self.error_kind is not None:
            out.append("completed run must not carry error_kind")
        if self.condition in (Condition.M, Condition.RM, Condition.VS, Condition.RM_RANDOM):
            if not self.frozen_library_snapshot:
                out.append(f"condition {self.condition.value} requires a frozen library snapshot")
        elif self.frozen_library_snapshot:
            out.append(f"condition {self.condition.value} must not use a component library")
        return out


def check_resume(original: RunManifest, resumed: RunManifest) -> None:
    """A resume continues one replicate; it is never a new replicate."""
    if resumed.resume_of != original.run_id:
        raise SchemaError("resumed run must point at the original run_id")
    same = ("task_id", "condition", "replicate_id", "requested_model", "harness",
            "harness_version", "config_hash", "frozen_library_snapshot")
    for name in same:
        if getattr(original, name) != getattr(resumed, name):
            raise SchemaError(f"resume changed {name}")


def are_independent_replicates(a: RunManifest, b: RunManifest) -> bool:
    """True only for distinct replicate ids with no resume link between them."""
    if a.task_id != b.task_id or a.condition != b.condition:
        return False
    if a.resume_of or b.resume_of:
        return False
    return a.replicate_id != b.replicate_id


@dataclass(frozen=True)
class Prediction:
    run_id: str
    challenge_id: str
    kind: PredictionKind
    error_kind: ErrorKind | None = None
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (self.kind is PredictionKind.ERROR_OR_NO_ARTIFACT) != (self.error_kind is not None):
            raise SchemaError("error_kind is required exactly when kind is error_or_no_artifact")
