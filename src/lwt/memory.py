"""Executable memory: store, evidence rule, frozen libraries, retrieval, applicability, presentation, use
(docs/STAGE5_DESIGN.md §2–§8; D-044, D-045).

Pure, like lwt.refine: no model calls, and CodeQL only through an injected `check` (the recognizer on a
target's pair); the removal test is lwt.components.removal, the one Stage 4's extraction uses. Plain JSON files
and write-once directories under ROOT, $LWT_DATA_ROOT/data/memory:

    store/builds.jsonl         one row per construction attempt, failures included
    store/C-…/vN/              a version: its frozen pack (qlpack.yml, query.ql, ContainmentGuard.qll) and record.json
    libraries/index.jsonl      each frozen library's digest
    libraries/<name>/          LIBRARY.json, and C-…@vN/{record.json, ContainmentGuard.qll} per entry

A record's provenance names the `block` and `batch` it was built for and the builder's `harness` and
`reasoning_effort`; `no_window` marks an RM version whose run had no labelled developmental case (§4).
SUBJECTS is configs/split.yaml's per-subject mapping: role, origin_group, related_group, mechanism, repository.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from lwt.components import COMPONENT, PREDICATE, defines, imports
from lwt.config import REPO_ROOT, canonical_hash
from lwt.provenance import file_sha256, tree_digest
from lwt.qlfiles import agent_files, freeze_query, pack_root
from lwt.refine import normalize
from lwt.refine_run import Case
from lwt.schemas import (EVIDENCE_KINDS, AdmissionState, Applicability, ComponentRecord, ErrorKind, SchemaError,
                         label_leaks)

INTERFACE = f"predicate {PREDICATE}(DataFlow::Node node)"     # Stage 4's names, kept (§2.1)
MECHANISM = "java_cwe_022_path_traversal"
GROUPS = ("origin_group", "related_group")          # leave-group-out (§5); ("related_group",) is the pilot's fallback
CONSTRUCTION_ROLES, HOLDOUT_ROLES = ("development", "library_source"), ("course_holdout", "paper_holdout")
ADMITTED = (AdmissionState.RAW_ADMITTED, AdmissionState.EVIDENCE_ADMITTED)
PROMPTS = REPO_ROOT / "prompts" / "memory"
# (label source, label status) per evidence kind (§2.4); a developmental label's status is its label file's.
LABELS = {"reference": ("qlcoder_acceptance", "accepted"), "probe": ("oracle_execution", "demonstrated"),
          "developmental": ("challenge_construction", None)}
# (case kind, family, base) -> the protection form a card names (§7.2): never a case id or family code.
FORMS = {
    ("probe", "VULN", None): "a minimal java.util.zip extractor that writes each entry without a check",
    ("probe", "FIX", None): "a minimal java.util.zip extractor that checks the canonical path against the "
                            "destination plus a separator",
    ("probe", "T03", None): "a minimal java.util.zip extractor that checks a normalized java.nio Path with "
                            "Path.startsWith",
    ("developmental", "T00", "vulnerable"): "a real extractor without a containment check",
    ("developmental", "T00", "fixed"): "a real extractor with its own containment check",
    ("developmental", "T01", "vulnerable"): "a real extractor without a containment check, its locals renamed",
    ("developmental", "T01", "fixed"): "a real extractor with its own containment check, its locals renamed",
    ("developmental", "T03", "vulnerable"): "a real extractor given a normalized java.nio Path check with "
                                            "Path.startsWith",
    ("developmental", "T03", "fixed"): "a real extractor whose check is rewritten as a normalized java.nio Path "
                                       "check with Path.startsWith",
}


# -- store (§2) ----------------------------------------------------------------------------------------------------

def component_id(seed_run: str, method: str) -> str:
    """A lineage's opaque id (§2.1): a seed's raw, RM and RM_RANDOM versions share one; its VS versions have another."""
    return "C-" + _sha256(f"{seed_run}/VS" if method == "VS" else seed_run)[:8]


def ref(rec: ComponentRecord) -> str:
    return f"{rec.component_id}@v{rec.version}"


def pack_folder(ref: str) -> str:
    """A folder name for a pack holding REF's code. CodeQL reads '@' in a query path as a pack version ("Invalid
    package specification"), so a query under a folder named C-...@v2 never runs (c73170f; D-063)."""
    return ref.replace("@", "-")


def record(*, component_id: str, version: int, method: str, parent: str | None, code: str, origin: str,
           builder_model: str, patched: Iterable[str], decision: Mapping[str, Any],
           construction_cost: Mapping | None = None, provenance: Mapping | None = None,
           mechanism: str = MECHANISM) -> ComponentRecord:
    """One version's record (§2.3): CODE with its hash, imports and retrieval terms, Stage 4's interface, and
    DECISION's fields (`decide`, `decide_raw`). PATCHED: the origin's target methods, which never become terms."""
    return ComponentRecord(
        component_id=component_id, version=version, kind="barrier", interface=INTERFACE, code=code,
        code_hash=_sha256(code), dependencies=(*_imports(code), "codeql/java-all 7.4.0", "CodeQL 2.22.2"),
        origin_tasks=(origin,), builder_model=builder_model, applicability_conditions=("recognition/1",),
        construction_cost=dict(construction_cost or {}), method=method, parent=parent, module=COMPONENT,
        mechanism=mechanism, language="java", api_terms=api_terms(code, patched), provenance=dict(provenance or {}),
        **decision)


def write_version(root: Path, rec: ComponentRecord, query: Path) -> Path:
    """REC written once, with its decision, beside the frozen pack of QUERY (the origin query, integrated, with the
    component at its pack root): store/C-…/vN. An existing version raises, as does a pack whose component is not
    REC's code."""
    if file_sha256(pack_root(query) / f"{rec.module}.qll") != rec.code_hash:
        raise SchemaError(f"{ref(rec)}: the pack's component is not the record's code")
    out = root / "store" / rec.component_id / f"v{rec.version}"
    out.parent.mkdir(parents=True, exist_ok=True)
    freeze_query(query, out)                                    # mkdir without exist_ok: write-once
    with (out / "record.json").open("x") as f:
        json.dump(asdict(rec), f, indent=2, default=str)
    return out


def load(root: Path, version: str) -> ComponentRecord:
    """A stored version, "C-…@vN". Its component file must still have the recorded hash."""
    cid, _, n = version.partition("@v")
    return _read(root / "store" / cid / f"v{n}")


def versions(root: Path, cid: str) -> list[ComponentRecord]:
    """Every version of a lineage, rejected ones included, in order."""
    return sorted((_read(d) for d in (root / "store" / cid).glob("v*")), key=lambda r: r.version)


def superseded(root: Path, rec: ComponentRecord) -> bool:
    """Derived, never written (§2.2): REC was admitted, and so was a later version of its lineage and method."""
    return rec.admission_status in ADMITTED and any(
        v.version > rec.version and v.method == rec.method and v.admission_status in ADMITTED
        for v in versions(root, rec.component_id))


def append_build(root: Path, row: Mapping[str, Any]) -> None:
    """One construction attempt, failures included, to store/builds.jsonl (§2.1)."""
    append_jsonl(root / "store" / "builds.jsonl", {"at": _now(), **row})


def _read(d: Path) -> ComponentRecord:
    """A version or library entry from its directory. The constructor refuses evidence of a foreign kind."""
    data = json.loads((d / "record.json").read_text())
    data["admission_status"] = AdmissionState(data["admission_status"])
    rec = ComponentRecord(**{k: tuple(v) if isinstance(v, list) else v for k, v in data.items()})
    if file_sha256(d / f"{rec.module}.qll") != rec.code_hash or _sha256(rec.code) != rec.code_hash:
        raise SchemaError(f"{d}: code hash mismatch")
    return rec


# -- decision (§3; D-044) --------------------------------------------------------------------------------------------

def entries(cases: Sequence[Case], with_rows: Mapping[str, Mapping], without_rows: Mapping[str, Mapping], *,
            version: int, run: str, host: str = "origin-integrated") -> list[dict]:
    """One evidence entry per case (§2.4): what the version's query predicts on it under QLCoder's rule (the sink
    rule beside it), and what its none() stub predicts. Rows are lwt.protocol_a.predict's. Only acquired labels
    count, so CASES are the reference pair, the probes and the *selected* developmental examples."""
    out = []
    for c in cases:
        if c.kind not in EVIDENCE_KINDS:
            raise SchemaError(f"{c.case_id}: a {c.kind} case is never evidence")
        w, wo = with_rows.get(c.case_id, {}), without_rows.get(c.case_id, {})
        observed, without = w.get("positive"), wo.get("positive")
        (form, base), (source, status) = _form(c), LABELS[c.kind]
        out.append({"case": c.case_id, "kind": c.kind, "form": form, "base": base, "expected": c.expected,
                    "observed": observed, "observed_with_sink": w.get("positive_with_sink"), "without": without,
                    "load_bearing": observed is not None and without is not None and observed != without,
                    "host": host, "rule": "patched-method (D-037)", "label_source": source,
                    "label_status": status or c.row["label_status"], "version": version, "run": run,
                    "result_key": w.get("result_key"), "result_key_without": wo.get("result_key")})
    return out


def decide(evidence: Sequence[Mapping], *, inherited: Sequence[Mapping] = (), min_support: int = 1) -> dict:
    """The evidence rule E1–E4 (§3.4) on one version's entries. L is the selected developmental examples, plus the
    probes when the version flags the vulnerable one (D-034 rule 3). Returns the record's decision fields;
    INHERITED (`inherit`) joins its contradicting evidence."""
    reference = [e for e in evidence if e["kind"] == "reference"]
    probes = [e for e in evidence if e["kind"] == "probe"]
    in_l = _in_l(evidence)
    probes_apply = any(e["kind"] == "probe" for e in in_l)
    why = []
    if errors := [e["case"] for e in evidence if e["observed"] is None or e["without"] is None]:
        why.append(f"engineering: E1: an evaluation did not run on {errors}")
    if not (len(reference) == 2 and all(e["observed"] is e["expected"] for e in reference)):
        why.append("engineering: E2: the reference pair is not separated")
    if not any(e["load_bearing"] for e in reference):
        why.append("engineering: E2: removing the component changes no reference prediction")
    for e in in_l:
        if e["expected"] is True and e["observed"] is False:
            cause = {True: "the component suppresses a true alert",               # the stub flags it
                     False: "the source query does not reach it"}.get(e["without"], "its stub did not run")
            why.append(f"evidence: E3: {e['case']} is labelled vulnerable and silent: {cause}")
    # For a barrier, support is a labelled-safe case it recognizes: silent, and flagged without it. VULN never is.
    support = [e for e in in_l if e["expected"] is False and e["observed"] is False and e["load_bearing"]]
    if len(support) < min_support:
        why.append(f"evidence: E4: {len(support)} load-bearing support case(s), {min_support} required")
    status = AdmissionState.REJECTED if why else AdmissionState.EVIDENCE_ADMITTED
    unaccepted = [e["case"] for e in (*reference, *in_l) if e["label_status"] not in ("accepted", "demonstrated")]
    if unaccepted:
        why.append(f"evidence: provisional: rests on labels not accepted: {unaccepted}")
    assumptions = {"untested beyond the listed forms": True,
                   "evidence is whole-program, through its source query": True,
                   "the fixed probes do not apply": bool(probes) and not probes_apply,
                   "rests on labels not accepted": bool(unaccepted)}
    return {"admission_status": status, "why": tuple(why),
            "supporting_evidence": tuple(e for e in (*reference, *in_l) if e["observed"] is e["expected"]),
            "contradicting_evidence": (*counterexamples(evidence), *inherited),
            "scope": _forms(support),
            "exclusions": _forms(e for e in in_l if e["expected"] is False and e["observed"] is True),
            "unresolved_assumptions": tuple(a for a, applies in assumptions.items() if applies)}


def decide_raw(accepted: bool, why: Sequence[str], evidence: Sequence[Mapping]) -> dict:
    """Raw admission (M; §3.2): the extraction's own verdict on the origin reference pair, whose two entries are the
    evidence. A failed extraction is an engineering failure, never contradicting evidence (handoff §11.2)."""
    return {"admission_status": AdmissionState.RAW_ADMITTED if accepted else AdmissionState.REJECTED,
            "why": tuple(f"engineering: {w}" for w in why),
            "supporting_evidence": tuple(e for e in evidence if e["observed"] is e["expected"]),
            "contradicting_evidence": (), "scope": (), "exclusions": (),
            "unresolved_assumptions": ("tested only by its source query's acceptance check",)}


def counterexamples(evidence: Sequence[Mapping]) -> list[Mapping]:
    """The entries of a version's evidence set L (`decide`) whose prediction ran and contradicts their label."""
    return [e for e in _in_l(evidence) if e["observed"] is not None and e["observed"] is not e["expected"]]


def inherit(parent: ComponentRecord | None, predictions: Mapping[str, bool | None],
            found: Sequence[Mapping] = ()) -> tuple[dict, ...]:
    """PARENT's counterexamples, for its child's contradicting evidence (§2.2): those its record holds (its own and
    its chain's), and FOUND, those the child's construction run found on the parent itself (`counterexamples` of
    the parent's entries on its own L). Each stays tagged with the version that failed it, and gets the child's
    prediction ("now"). History follows `parent` only: a VS version inherits nothing, and scope narrowing never
    erases a counterexample."""
    if parent is None:
        return ()
    return tuple({**e, "now": predictions.get(e["case"])} for e in (*parent.contradicting_evidence, *found))


def _in_l(evidence: Sequence[Mapping]) -> list[Mapping]:
    """L (§3.4): the selected developmental examples, plus the probes when the version flags the vulnerable one."""
    probes_apply = any(e["kind"] == "probe" and e["form"] == "VULN" and e["observed"] is True for e in evidence)
    return [e for e in evidence if e["kind"] == "developmental" or (e["kind"] == "probe" and probes_apply)]


def _form(c: Case) -> tuple[str, str | None]:
    if c.kind == "probe":
        return c.case_id.removeprefix("probe-"), None
    if c.kind == "developmental":
        return c.row["family"], c.row["base"]
    return "reference", "vulnerable" if c.expected else "fixed"


def _forms(evidence: Iterable[Mapping]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(FORMS[e["kind"], e["form"], e["base"]] for e in evidence))


# -- freezing (§4) -------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Library:
    path: Path
    digest: str                                  # as frozen (libraries/index.jsonl)
    info: Mapping[str, Any]                      # LIBRARY.json
    records: tuple[ComponentRecord, ...]

    def problems(self) -> list[str]:
        """Why the library is no longer as frozen; empty if intact."""
        return [] if tree_digest(self.path) == self.digest else [f"library {self.path.name}: its digest changed"]


def freeze_library(root: Path, *, name: str, block: Mapping[str, str], condition: str, batch: str,
                   subjects: Mapping[str, Mapping], rules: Sequence[str], code_state: Mapping,
                   mechanism: str = MECHANISM) -> Library:
    """Freeze the library of BLOCK's CONDITION (M, RM, RM_RANDOM or VS) for BATCH, once, as libraries/NAME (§4).
    Per lineage it takes the latest admitted version of the condition's method; RM_RANDOM takes the RM version where
    no selection could run. It refuses the whole library, naming the cause, for a break of protocol: another
    builder, an origin outside the construction roles or sharing a group with a holdout subject, a hash mismatch, a
    foreign evidence kind (both on load) or an existing name. A version that cannot be offered as it is, because its
    card or a name an agent sees leaks or its code imports a library an entry does not carry (`_unfit`), is dropped
    with its reasons, as are versions with the same normalized code as a lower id."""
    path = root / "libraries" / name
    if path.exists():
        raise SchemaError(f"library {name} already exists")
    picked = []
    for lineage in sorted((root / "store").glob("C-*")):
        built = [r for r in versions(root, lineage.name) if r.admission_status in ADMITTED and _takes(condition, r)
                 and r.provenance.get("block") == block["name"] and r.provenance.get("batch") == batch
                 and r.mechanism == mechanism]
        if built:
            picked.append(built[-1])
    if problems := [p for r in picked for p in _refusals(r, block, subjects)]:
        raise SchemaError(f"freezing {name} refused: " + "; ".join(problems))
    repositories = {x for m in subjects.values() if m.get("repository")
                    for x in (m["repository"], m["repository"].split("/")[-1])}     # owner/name, and name alone
    kept, dropped = [], []
    for r in picked:                                            # lineages in id order: the lowest id is kept
        same = next((k for k in kept if normalize(k.code) == normalize(r.code)), None)
        if why := _unfit(r, root / "store" / r.component_id / f"v{r.version}", repositories):
            dropped.append({"entry": ref(r), "why": why})
        elif same:
            dropped.append({"entry": ref(r), "same_code_as": ref(same)})
        else:
            kept.append(r)
    path.mkdir(parents=True)
    for r in kept:
        (path / ref(r)).mkdir()
        for f in ("record.json", f"{r.module}.qll"):
            shutil.copy2(root / "store" / r.component_id / f"v{r.version}" / f, path / ref(r) / f)
    info = {"name": name, "block": block["name"], "condition": condition, "mechanism": mechanism, "language": "java",
            "batch": batch, "rules": list(rules), "code_state": code_state, "dropped": dropped,
            "entries": [{"ref": ref(r), "code_hash": r.code_hash, "record_sha256": canonical_hash(asdict(r)),
                         "origin_tasks": list(r.origin_tasks)} for r in kept]}
    with (path / "LIBRARY.json").open("x") as f:
        json.dump(info, f, indent=2, default=str)
    append_jsonl(root / "libraries" / "index.jsonl", {"name": name, "digest": tree_digest(path),
                                                       "block": block["name"], "condition": condition, "batch": batch,
                                                       "time": _now()})
    return load_library(root, name)


def load_library(root: Path, name: str) -> Library:
    """A frozen library, verified as a run starts (§4): its digest is the one recorded at freezing, and every
    entry's code has its hash. On a mismatch this raises, and the run does not start."""
    rows = [r for r in jsonl(root / "libraries" / "index.jsonl") if r["name"] == name]
    if not rows:
        raise SchemaError(f"library {name} was never frozen")
    path = root / "libraries" / name
    info = json.loads((path / "LIBRARY.json").read_text())
    lib = Library(path, rows[-1]["digest"], info, tuple(_read(path / e["ref"]) for e in info["entries"]))
    if problems := lib.problems():
        raise SchemaError("; ".join(problems))
    return lib


def end_check(lib: Library) -> dict | None:
    """As a run ends (§4 ★): a library that changed while the run held it makes the run an isolation violation."""
    problems = lib.problems()
    return {"error_kind": ErrorKind.ISOLATION_VIOLATION.value, "reason": "; ".join(problems)} if problems else None


def _takes(condition: str, r: ComponentRecord) -> bool:
    if condition == "RM_RANDOM" and r.method == "RM":
        return bool(r.provenance.get("no_window"))          # no selection could run: RM_RANDOM's procedure is RM's
    return r.method == {"M": "raw"}.get(condition, condition)


def _refusals(r: ComponentRecord, block: Mapping[str, str], subjects: Mapping[str, Mapping]) -> list[str]:
    builder = {"harness": r.provenance.get("harness"), "model": r.builder_model,
               "effort": r.provenance.get("reasoning_effort")}
    out = [f"{ref(r)}: built with {k} {v}, not the block's" for k, v in builder.items() if k in block and block[k] != v]
    for origin in r.origin_tasks:
        meta = subjects.get(origin, {})
        if meta.get("role") not in CONSTRUCTION_ROLES:
            out.append(f"{ref(r)}: origin {origin} is not a construction subject")
        out += [f"{ref(r)}: origin {origin} shares its {g} with holdout {s}" for s, m in subjects.items()
                if m.get("role") in HOLDOUT_ROLES for g in shared(meta, m, GROUPS)]
    return out


def _unfit(r: ComponentRecord, pack: Path, repositories: Iterable[str]) -> list[str]:
    """Why version R, stored with its origin PACK, cannot be offered as it is (§2.3, §4): its rendered card (code
    included) or a name an agent sees leaks (`card_problems`), or its code imports another library of its pack,
    which an entry, holding only its own file, does not carry ("no other component")."""
    others = {f.relative_to(pack).with_suffix("").as_posix().replace("/", ".") for f in pack.rglob("*.qll")
              if f != pack / f"{r.module}.qll"}
    return [*card_problems(render([r]), agent_names(r), repositories),
            *(f"imports {m}, a library of its origin pack that the entry does not carry"
              for m in _IMPORTED.findall(r.code) if m in others)]


def shared(a: Mapping, b: Mapping, groups: Iterable[str]) -> list[str]:
    """The GROUPS that subjects A and B share."""
    return [g for g in groups if a.get(g) and a.get(g) == b.get(g)]


# -- retrieval (§5) ------------------------------------------------------------------------------------------------

_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_LITERAL = re.compile(r'"([A-Za-z_$][\w$]*)"')


def diff_terms(diff: str) -> set[str]:
    """The Java identifiers on the + and − code lines of the non-test .java files in a CVE diff. File headers and @@
    lines are skipped, so paths, hashes, line numbers and signatures never become terms."""
    terms, counted = set(), False
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            path = line.split(" b/")[-1]
            counted = path.endswith(".java") and "/test/" not in f"/{path}"
        elif counted and line.startswith(("+", "-")) and not line.startswith(("+++ ", "--- ")):
            terms.update(_IDENT.findall(line[1:]))
    return terms


def api_terms(code: str, patched: Iterable[str]) -> tuple[str, ...]:
    """A component's retrieval terms: the identifier-like string literals of its code, i.e. the APIs it matches,
    minus its origin's patched names (PATCHED: "file::Class.method" or "file::method" targets)."""
    own = {n for t in patched for n in (Path(t.split("::")[0]).stem, *t.split("::")[-1].split("."))}
    return tuple(sorted(set(_LITERAL.findall(code)) - own))


def retrieve(records: Iterable[ComponentRecord], diff: str, target: str, subjects: Mapping[str, Mapping], *,
             groups: Sequence[str] = GROUPS, top: int = 2) -> dict:
    """The compatible components ranked by the terms they share with TARGET's CVE diff, ties by id (§5). Those whose
    origin shares one of GROUPS with the target are excluded, and a score of 0 is never retrieved."""
    meta, terms = subjects[target], diff_terms(diff)
    exclusions, scored = [], []
    for r in records:
        if (r.kind, r.mechanism, r.language) != ("barrier", meta["mechanism"], meta.get("language", "java")):
            continue
        if groups_shared := [{"origin": o, "group": g} for o in r.origin_tasks
                             for g in shared(subjects[o], meta, groups)]:
            exclusions.append({"component": ref(r), "shared": groups_shared})
        else:
            scored.append((r, sorted(set(r.api_terms) & terms)))
    scored.sort(key=lambda x: (-len(x[1]), x[0].component_id, x[0].version))
    return {"diff_sha256": _sha256(diff), "terms": sorted(terms), "exclusions": exclusions,
            "ranking": [{"component": ref(r), "score": len(m), "matched": m} for r, m in scored],
            "retrieved": [ref(r) for r, m in scored if m][:top]}


# -- applicability (§6) --------------------------------------------------------------------------------------------

RECOGNIZE = """/** @kind problem
 *  @id lwt/recognize */
import java
import semmle.code.java.dataflow.DataFlow
import ContainmentGuard
from DataFlow::Node n where isContainmentGuarded(n) select n, "recognized"
"""


def check_pack(rec: ComponentRecord, out: Path) -> Path:
    """The recognizer's pack under OUT, outside the workspace: upstream's qlpack, the component and the query."""
    out.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", out / "qlpack.yml")
    (out / f"{rec.module}.qll").write_text(rec.code)
    (out / "recognize.ql").write_text(RECOGNIZE)
    return out / "recognize.ql"


def verdict(fixed: bool | None, vulnerable: bool | None) -> tuple[Applicability, str]:
    """§6's table: whether the recognizer holds in a target method of the fixed and of the vulnerable version.
    None: that check did not run, or no target method is present in that version."""
    if vulnerable:
        return Applicability.UNSUPPORTED, "it would treat code before the fix as protected"
    if fixed is None or vulnerable is None:
        return Applicability.UNKNOWN, "the check could not be made"
    if fixed:
        return Applicability.SUPPORTED, "it recognizes the protection the change adds, and nothing before it"
    return Applicability.UNSUPPORTED, "it does not recognize this target's protection"


# -- presentation (§7) ---------------------------------------------------------------------------------------------

_ADMISSION = ("the query it was extracted from, rewritten to import it, gives the same results on that project's "
              "two versions, and removing it changes them.")
_LEAKS = (("CVE id", re.compile(r"CVE-\d{4}-\d+", re.I)), ("challenge id", re.compile(r"\bZS-\w+")),
          ("component id", re.compile(r"\bC-[0-9a-f]{8}\b")),
          ("family code", re.compile(r"\b(?:T\d\d|REF|STRICT|VULN|FIX)\b")),
          ("hex string", re.compile(r"\b[0-9a-fA-F]{12,}\b")))
# The names a component declares: predicates (with a result type too), classes, modules and newtypes. A typed name
# must open a parameter list, so a local variable (`Expr e |` in an exists) is no declaration.
_DECLARED = re.compile(r"^\s*(?:(?:private|cached|deprecated|final|override|additional|abstract)\s+)*"
                       r"(?:(?:predicate|class|module|newtype)\s+(\w+)|[A-Z][\w:]*\s+(\w+)\s*\()", re.M)
_IMPORTED = re.compile(r"^\s*(?:private\s+)?import\s+([\w.]+)", re.M)


def render(records: Sequence[ComponentRecord]) -> str:
    """The prompt section offering RECORDS (§7.2), empty when nothing is offered. It names no case, family, origin,
    builder, version, score, line or label status."""
    if not records:
        return ""
    return (PROMPTS / "section.md").read_text().format(cards="\n\n".join(map(_card, records))).strip("\n")


def _card(r: ComponentRecord) -> str:
    tested, untested = "", "every form of protection other than that project's own fix."
    if r.method != "raw":                        # M cards have no tested lines
        own = [e for e in (*r.supporting_evidence, *r.contradicting_evidence) if e["kind"] != "reference"
               and "now" not in e]
        lines = {"recognized as protected": r.scope,
                 "flagged as unprotected": _forms(e for e in own if e["expected"] and e["observed"]),
                 "not recognized": r.exclusions,
                 "earlier counterexamples it now gets right": _forms(
                     e for e in r.contradicting_evidence if "now" in e and e["now"] is e["expected"])}
        n = len({e["case"] for e in own})
        tested = (f" It was also tested on {n} labelled programs (finite tests, not a proof):"
                  + "".join(f"\n  - {k}: {'; '.join(v)}" for k, v in lines.items() if v))
        untested = "every form of protection not listed above."
    return (PROMPTS / "card.md").read_text().format(
        interface=r.interface, predicate=re.search(r"predicate\s+(\w+)", r.interface).group(1), admission=_ADMISSION,
        tested=tested, untested=untested, code=r.code.rstrip("\n")).strip("\n")


def agent_names(r: ComponentRecord) -> list[str]:
    """The names of a component an agent sees: its file and the names its code declares (comments aside)."""
    code = re.sub(r"/\*.*?\*/|//[^\n]*", "", r.code, flags=re.S)
    return [f"{r.module}.qll", *(keyword or typed for keyword, typed in _DECLARED.findall(code))]


def card_problems(text: str, names: Iterable[str] = (), repositories: Iterable[str] = ()) -> list[str]:
    """Why a rendered card (with its code), or the NAMES an agent sees, may not reach an agent (§4): a label-bearing
    name, or a CVE id, challenge id, component id, family code, long hex string or repository name in the text."""
    problems = [f"label-bearing name {n!r}" for n in label_leaks(names)]
    problems += [f"{what} {m!r}" for what, pattern in _LEAKS for m in pattern.findall(text)]
    return problems + [f"repository name {r!r}" for r in sorted(repositories)
                       if re.search(rf"(?<![\w-]){re.escape(r)}(?![\w-])", text, re.I)]


def tokens(text: str) -> int:
    """Estimated tokens, ⌈UTF-8 bytes / 3⌉ (§7.3 ★): conservative for code, and the codebase has no tokenizer."""
    return -(-len(text.encode()) // 3)


def with_section(prompt: str, section: str) -> str:
    """PROMPT with SECTION inserted before its trailing run of `## CRITICAL:` headings (§7.1), matched by prefix
    (Codex's stop heading ends with a space); PROMPT itself when SECTION is empty, i.e. on fallback."""
    if not section:
        return prompt
    lines = prompt.splitlines(keepends=True)
    headings = [i for i, line in enumerate(lines) if line.startswith("## ")]
    run = len(headings)
    while run and lines[headings[run - 1]].startswith("## CRITICAL:"):
        run -= 1
    if run == len(headings):
        raise ValueError("the prompt has no trailing '## CRITICAL:' heading")
    at = headings[run]
    return "".join(lines[:at]) + _inserted(section) + "".join(lines[at:])


def without_section(prompt: str, section: str) -> str:
    """PROMPT with SECTION taken out again: a Phase 3 prompt minus its section is the upstream builder's output."""
    return prompt.replace(_inserted(section), "", 1) if section else prompt


def _inserted(section: str) -> str:
    return section.rstrip("\n") + "\n\n"


# -- the Selection a memory run consumes, and events (§7.1, §8.1) -----------------------------------------------------

CONTEXT = ("run_id", "unit", "task_id", "condition", "block", "replicate", "library")


@dataclass(frozen=True)
class Events:
    """A run's memory events, appended to PATH (runs/<id>/memory_events.jsonl) with CONTEXT's fields. Their seq
    continues the file, so the processes of one run append in order."""
    path: Path
    context: Mapping[str, Any]

    def log(self, event: str, detail: Mapping[str, Any], *, component: str | None = None,
            code_hash: str | None = None, phase: str | None = None, invocation_id: str | None = None) -> dict:
        row = {"v": 1, "seq": 1 + len(jsonl(self.path)), "at": _now(), **{k: self.context.get(k) for k in CONTEXT},
               "component": component, "code_hash": code_hash, "event": event, "phase": phase,
               "invocation_id": invocation_id, "detail": dict(detail)}
        append_jsonl(self.path, row)
        return row


@dataclass(frozen=True)
class Selection:
    """All a memory run's adapter is given (§7.1): the files to seed into the workspace as Phase 3 starts, the
    section of every Phase 3 prompt, and the offers, (version, file, code hash) each. On fallback it is empty, and
    the prompts are Q's."""
    files: Mapping[str, str] = field(default_factory=dict)
    section: str = ""
    offers: tuple[tuple[str, str, str], ...] = ()
    retrieval: Mapping[str, Any] = field(default_factory=dict)     # for runs/<id>/memory/selection.json
    retrieval_snapshot: str | None = None

    @property
    def offered(self) -> tuple[str, ...]:
        """The versions offered, "C-…@vN"."""
        return tuple(component for component, _, _ in self.offers)


# record -> the recognizer's rows on the target's pair, {"fixed": row, "vulnerable": row}: positive (None if it did
# not run or no target method is present), error_kind, result_key.
Check = Callable[[ComponentRecord], Mapping[str, Mapping]]


def plan(lib: Library, *, diff: str, target: str, subjects: Mapping[str, Mapping], check: Check, events: Events,
         groups: Sequence[str] = GROUPS, top: int = 2, budget: int = 3000) -> Selection:
    """Retrieval, applicability and the offer for one memory run, before Phase 1 (§5–§7). Only the highest-ranked
    supported component per interface is offered, and over BUDGET the lowest-ranked offer is dropped; code is never
    truncated. Every step is logged."""
    found = retrieve(lib.records, diff, target, subjects, groups=groups, top=top)
    found["library"] = lib.digest
    events.log("retrieval", found)
    by_ref, supported, verdicts = {ref(r): r for r in lib.records}, [], []
    for name in found["retrieved"]:
        r = by_ref[name]
        rows = check(r)
        v, reason = verdict(rows["fixed"].get("positive"), rows["vulnerable"].get("positive"))
        verdicts.append(v)
        per_version = {k: {x: rows[k].get(x) for x in ("positive", "error_kind", "result_key")}
                       for k in ("fixed", "vulnerable")}
        events.log("applicability", {"verdict": v.value, "reason": reason, **per_version}, component=name,
                   code_hash=r.code_hash)
        if v is Applicability.SUPPORTED:
            supported.append(r)
    offers = []
    for r in supported:                                   # in rank order
        if any(o.interface == r.interface for o in offers):
            events.log("not_offered", {"reason": "one offer per interface"}, component=ref(r), code_hash=r.code_hash)
        else:
            offers.append(r)
    while offers and tokens(render(offers)) > budget:
        r = offers.pop()
        events.log("not_offered", {"reason": "budget"}, component=ref(r), code_hash=r.code_hash)
    section = render(offers)
    for r in offers:
        events.log("offered", {"file": f"{r.module}.qll", "tokens": tokens(section)}, component=ref(r),
                   code_hash=r.code_hash)
    if not offers:
        reason = ("none retrieved" if not found["retrieved"] else "over budget" if supported else
                  "unknown" if Applicability.UNKNOWN in verdicts else "none supported")
        events.log("fallback", {"reason": reason})
    snapshot = canonical_hash({k: found[k] for k in ("library", "diff_sha256", "ranking", "exclusions")})
    return Selection(files={f"{r.module}.qll": r.code for r in offers}, section=section,
                     offers=tuple((ref(r), f"{r.module}.qll", r.code_hash) for r in offers), retrieval=found,
                     retrieval_snapshot=snapshot)


# -- actual use (§8.2; the removal test is lwt.components.removal) ----------------------------------------------------

def file_event(path: Path, before: str | None, code_hash: str) -> tuple[str, str | None] | None:
    """What a Phase 3 window did to the offered file at PATH, whose SHA-256 was BEFORE (None: absent):
    ("adapted" | "deleted" | "restored", its SHA-256 now), or None if it is unchanged."""
    after = file_sha256(path) if path.exists() else None
    if after == before:
        return None
    return ("deleted" if after is None else "restored" if after == code_hash else "adapted"), after


def use_state(query: Path | None, code_hash: str) -> str:
    """How the final pack of frozen QUERY uses the offered component: imported (a file imports it, and its file is
    the frozen version), adapted (imported, but changed), inlined (no import, but another file defines the
    predicate), not_imported, or no_artifact when nothing was accepted. The seeded file stays in every frozen pack,
    so its presence alone is not use. Renamed copies are not detected."""
    if query is None:
        return "no_artifact"
    files = agent_files(pack_root(query))
    library = [f for f in files if f.name == f"{COMPONENT}.qll"]
    if any(imports(f.read_text()) for f in files):
        return "imported" if any(file_sha256(f) == code_hash for f in library) else "adapted"
    inlined = any(defines(f.read_text()) for f in files if f not in library)
    return "inlined" if inlined else "not_imported"


# -- helpers -------------------------------------------------------------------------------------------------------

def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _imports(code: str) -> list[str]:
    return [line.strip() for line in code.splitlines() if re.match(r"\s*(?:private\s+)?import\s", line)]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def jsonl(path: Path) -> list[dict]:
    """The rows of a JSON-lines file (blank lines skipped); none if it does not exist."""
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def append_jsonl(path: Path, row: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:
        f.write(json.dumps(row, default=str) + "\n")
