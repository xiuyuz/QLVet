"""scripts/fresh_tables.py and the report's table generator (tables/make_fresh_table.py in the report's checkout).

- On the frozen method's post-hoc development replay (28be32d, D-088), whose two bundles have the fresh export's
  format: the numbers reproduce the replay's v2_tables.md (each draw's cells at the method level, and the sums behind
  each bundle's totals), and the check against the scorer's report.md agrees on each bundle and stops the script on a
  changed number. Skipped where the replay's outputs or the evaluator registries that scored them are absent; each
  bundle loads once, through the scorer.
- On a synthetic fresh test, offline, with no registry and no data root (review FT-010): jLEMS, Bytecode Viewer and
  JMRI in QTIWorks' place, as the scorer loads them, with distinct values in fit 1 and fit 2 and an item 3 that holds
  under the installed-slot reading and fails under reading 5. The scorer's own `render` writes report.md, and
  `fresh_tables` and `lwt.fresh_criterion` write the numbers and both criterion runs; then the table generator, found
  at $LWT_FRESH_TABLE_GENERATOR, at report-tables/ in a review snapshot or in the report's checkout beside this one
  (skipped where none is), turns them into the table. Each mismatch the review reproduced stops the script concerned.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt import stage6_scoring as sc
from lwt.config import REPO_ROOT
from lwt.provenance import file_sha256
from lwt.stage6_scoring import Target, Variant

sys.path.insert(0, str(REPO_ROOT / "scripts"))

REPLAY = Path("data") / "stage6-v3-proto" / "28be32d"            # D-088's final replay of the frozen method
REGISTRIES = {"export": Path("~/repo/lwt-s6-launch").expanduser(),   # the registry that scored each bundle
              "export-extra": Path("~/repo/lwt-s6-extra").expanduser()}
NAMES = {"CVE-2022-26049": "goomph", "CVE-2022-22932": "karaf", "CVE-2020-8570": "Kubernetes",   # v2_tables.md's rows
         "CVE-2023-40828": "pf4j", "CVE-2023-37476": "OpenRefine", "CVE-2022-4772": "Widoco"}
OTHER = ("builtin", "scoped_union", "scoped_union_top1")          # the other arms v2_tables.md shows


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip()[1:-1].split("|")]


def per_draw(text: str) -> dict[str, dict[str, str]]:
    """v2_tables.md's "Per draw, method level" table: draw ("goomph 1") -> setting -> cell."""
    section = text.split("## Per draw, method level", 1)[1].split("\n## ", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("|")]
    head = _cells(rows[0])
    return {c[0]: dict(zip(head[1:], c[1:])) for c in map(_cells, rows[2:])}


def frac(n: int, d: int) -> str:
    return f"{n}/{d}" if d else "–"


def cell(name: str, e: dict) -> str:
    """A setting's numbers as the replay's table prints them (`_cell` in scripts/stage6_v2_replay.py, cd599c0)."""
    if not e["ran"]:
        return "–"
    unknown = f" ({e['unknown_pairs']}?)" if e["unknown_pairs"] else ""
    return (f"{frac(e['alerts_unsafe'], e['unsafe'])} {frac(e['alerts_safe'], e['safe_ran'])} "
            f"{frac(e['complete'], e['pairs'])}{unknown}" + (f" [{e['arm']}]" if e["arm"] != name else ""))


@pytest.fixture(scope="module", params=sorted(REGISTRIES))
def replay(request, data_root, tmp_path_factory):
    """(the replay's folder, the bundle, its fresh_numbers.json), made by the script itself into a new folder."""
    import fresh_tables
    root, bundle = data_root / REPLAY, request.param
    if not (root / "v2_tables.md").is_file() or not (REGISTRIES[bundle] / "private_evaluation").is_dir():
        pytest.skip("no 28be32d replay, or not the registry that scored this bundle, on this machine")
    folder = tmp_path_factory.mktemp(bundle)
    assert fresh_tables.main([str(root / bundle / "scored"), "--registry", str(REGISTRIES[bundle]), "--out",
                              str(folder)]) == 0
    assert (folder / "fresh_numbers.md").is_file()
    return root, bundle, json.loads((folder / "fresh_numbers.json").read_text())


def test_the_numbers_reproduce_the_replays_per_draw_cells_for_the_eight_settings(replay):
    import fresh_tables
    root, bundle, body = replay
    table = per_draw((root / "v2_tables.md").read_text())
    assert body["settings"] == list(fresh_tables.SETTINGS)
    rows = []
    for cve, c in body["cves"].items():
        for f in c["fits"].values():
            row = f"{NAMES[cve]} {f['draw']}"
            rows.append(row)
            assert list(f["settings"]) == list(fresh_tables.SETTINGS)
            assert not set(f["other_arms"]) & set(fresh_tables.SETTINGS)         # never mixed into the eight
            for name in fresh_tables.SETTINGS:
                assert cell(name, f["settings"][name]) == table[row][name], (row, name)
            for name in OTHER:                                   # the other arms the replay's table also shows
                assert cell(name, f["other_arms"].get(name) or {"ran": False}) == table[row][name], (row, name)
            for name, sel in f["ladders"].items():               # the arm each ladder selected, as recorded
                assert f["settings"][name]["arm"] == sel["selected"]
    # the main study's bundle holds goomph and karaf, the extension's the other four targets: 12 draws in all
    assert len(rows) == (4 if bundle == "export" else 8) and set(rows) <= set(table)


def test_the_totals_are_the_sums_of_the_replays_cells_over_the_bundle(replay):
    root, _, body = replay
    table = per_draw((root / "v2_tables.md").read_text())
    rows = [f"{NAMES[cve]} {f['draw']}" for cve, c in body["cves"].items() for f in c["fits"].values()]
    for kind, names in (("settings", body["settings"]), ("other_arms", OTHER)):
        for name in names:
            ran = [table[r][name].split(" [")[0].split(" ") for r in rows if table[r][name] != "–"]
            want = {"draws": len(ran), "of": len(rows)}
            for i, (num, den) in enumerate((("alerts_unsafe", "unsafe"), ("alerts_safe", "safe_ran"),
                                            ("complete", "pairs"))):
                parts = [x[i].split("/") if x[i] != "–" else ("0", "0") for x in ran]
                want |= {num: sum(int(p[0]) for p in parts), den: sum(int(p[1]) for p in parts)}
            got = body["totals"][kind][name]
            assert {k: got[k] for k in want} == want, (kind, name)


def test_the_check_agrees_with_the_report_and_stops_on_a_changed_number(replay, tmp_path, monkeypatch):
    import fresh_tables
    root, bundle, body = replay
    assert body["report_check"]["mismatches"] == [] and body["report_check"]["compared"] > 300
    cves = body["cves"]
    cve, first = next(iter(cves.items()))
    e = first["fits"]["fit1"]["settings"]["original"]
    text = (root / bundle / "scored" / "report.md").read_text()
    row = next(line for line in text.splitlines() if line.startswith(f"| {first['target']} | 1 | original | "))
    cells = row.split(" | ")
    cells[4] = f"{e['alerts_unsafe'] + 1}/{e['unsafe']} / " + cells[4].split(" / ", 1)[1]   # one more unsafe caught
    ladders = next(line for line in text.splitlines() if line.startswith("Ladders (D-085"))
    selected = re.search(r": v2 selects (\w+) \(", ladders)[1]
    other = "builtin" if selected != "builtin" else "original"
    changed = text.replace(row, " | ".join(cells), 1).replace(
        ladders, ladders.replace(f": v2 selects {selected} (", f": v2 selects {other} (", 1), 1)
    export = tmp_path / "export"
    export.mkdir()
    (export / "report.md").write_text(changed)
    got = fresh_tables.check_report(export / "report.md", cves)
    where = f"{first['target']} draw 1"
    assert [m.split(": ")[:2] for m in got["mismatches"]] == [[where, "v2's selection"],
                                                              [f"{where} original", "summary, method level"]]
    monkeypatch.setattr(fresh_tables, "numbers", lambda paths, folder: cves)
    with pytest.raises(SystemExit, match="disagree with .* in 2 of .* checks; nothing was written"):
        fresh_tables.main([str(export), "--registry", str(REGISTRIES[bundle]), "--out", str(tmp_path / "out")])
    assert not (tmp_path / "out").exists()                       # nothing was written


# -- a synthetic fresh test: no registry, no data root (review FT-010) ------------------------------------------------

J, B, M = "CVE-2022-4583", "CVE-2022-21675", "CVE-2025-14311"     # jLEMS, Bytecode Viewer, JMRI
QTIWORKS, PDFBOX = "CVE-2022-39367", "CVE-2026-23907"
DISPOSITIONS = {J: "scored", B: "scored", QTIWORKS: "no verified pair", M: "scored", PDFBOX: "scored"}   # as D-092's
OP = ["A.java", "extract", "new FileOutputStream("]
CASES = ("anchor", "t7", "t8", "t9", "h", "hb", "v1", "s1")       # T00, its three twins, T04 and T04B, two others
GENERATOR = next((Path(p) for p in (os.environ.get("LWT_FRESH_TABLE_GENERATOR"),
                                    REPO_ROOT / "report-tables" / "make_fresh_table.py",
                                    REPO_ROOT.parent / "cs6215-report-cut" / "tables" / "make_fresh_table.py")
                  if p and Path(p).is_file()), None)


def _alerts(*cases: str) -> dict:
    return {c: c in cases for c in CASES}


SLOT = _alerts("t7", "t8", "t9", "hb", "v1")              # every pair complete, every unsafe variant caught
ARMS = {"original": _alerts("t7", "t9", "v1", "s1"),      # QLCoder: T07F and T09F, a false alarm on s1
        "none": _alerts(*CASES), "builtin": _alerts("t7", "t8", "t9", "v1"),   # the built-in rule misses T04B
        "learned": _alerts("hb", "v1"), "hand_written": SLOT, "scoped_union": SLOT, "scoped_union_top1": SLOT,
        "union": _alerts("t7", "t8", "t9", "hb", "v1", "h")}                    # an alarm on T04 breaks T04B


def _variants(tag: str) -> list[Variant]:
    rows = (("anchor", "fixed", "T00", "safe"), ("t7", "fixed", "T07F", "unsafe"), ("t8", "fixed", "T08F", "unsafe"),
            ("t9", "fixed", "T09F", "unsafe"), ("h", "fixed", "T04", "safe"), ("hb", "fixed", "T04B", "unsafe"),
            ("v1", "vulnerable", "T05", "unsafe"), ("s1", "fixed", "T01", "safe"))
    label = {"unsafe": "vulnerable", "safe": "target_negative"}
    return [Variant(f"{tag}-{c}", base, family, label[x], label[x], "accepted", None, f"{tag}-{c}", True)
            for c, base, family, x in rows]


def _checks(tag: str, pairs: bool = True) -> list[dict]:
    rows = (("T00", "T07F", "T07", "anchor", "t7"), ("T00", "T08F", "T08", "anchor", "t8"),
            ("T00", "T09F", "T09", "anchor", "t9"), ("T04", "T04B", "T08", "h", "hb")) if pairs else ()
    return [{"anchor_family": a, "family": f, "edit": e, "anchor": f"{tag}-{x}", "twin": f"{tag}-{y}",
             "location": [], "named_edit": [], "checked": True} for a, f, e, x, y in rows]


def _ladders(v2: str = "scoped_union", top1: str = "scoped_union_top1", gated: str = "builtin") -> dict:
    from lwt.stage6_records import LADDERS
    out = {}
    for name, sel in (("v2", v2), ("v2_top1", top1), ("gated_builtin", gated)):
        tried = LADDERS[name][:LADDERS[name].index(sel) + 1]
        out[name] = {"candidates": list(LADDERS[name]), "selected": sel,
                     "tests": [{"arm": a, "pair": "pass" if a == sel else "fail"} for a in tried],
                     "why": "; ".join(f"{a} {'passes' if a == sel else 'fails'} QLCoder's pair test" for a in tried)}
    return out


def _draw(tag: str, arms: dict, ladders: dict | None = None, status: str = "scored") -> dict:
    """One fit's draw as the scorer loads it (`Target.draws`): each arm's prediction records on the reference pair and
    the variants (the method level and the operation alike), each ladder setting with its selected arm's records."""
    preds = {a: {c: {"arm": a, "method": v, "operation": v, "operation_anchor": OP, "operation_lines": [14, 14]}
                 for c, v in {"reference-vulnerable": True, "reference-fixed": a == "none",
                              **{f"{tag}-{x}": y for x, y in verdicts.items()}}.items()}
             for a, verdicts in arms.items()}
    for name, sel in (ladders or {}).items():
        preds[name] = {c: {**r, "arm": name, "selected": sel["selected"]} for c, r in preds[sel["selected"]].items()}
    record = {"status": status, "arms": {a: f"/q/{a}.ql" for a in arms}, "note": "",
              "arm_status": {a: "accepted" if a == "original" else "built" for a in arms}, **(
                  {"ladders": ladders} if ladders else {})}
    return {"status": status, "record": record, "arms": preds, "stale": 0, **({"ladders": ladders} if ladders else {})}


def _targets() -> list[Target]:
    """jLEMS and Bytecode Viewer: the method's slot repairs T04B in both fits; the fits differ in the stored rule and
    the offered entry. JMRI: in fit 1 every candidate fails the pair test, so the ladders take QLCoder's query, which
    misses T08F and T04B where the empty slot alerts (item 3 under reading 5 only); in fit 2 the method's slot."""
    miss_t8 = _alerts("t7", "t9", "hb", "v1")                     # the offered entry alone, without T08F
    fits = {J: ({**ARMS}, {**ARMS, "learned": _alerts("v1"), "scoped_union_top1": miss_t8}),
            B: ({**ARMS, "learned": _alerts("v1"), "scoped_union_top1": miss_t8}, {**ARMS, "union": SLOT}),
            M: ({**ARMS}, {**ARMS})}
    tag = {J: "J", B: "B", M: "M"}
    out = []
    for cve, (one, two) in fits.items():
        first = _ladders("original", "original", "original") if cve == M else _ladders()
        out.append(Target(cve, cve, None, _variants(tag[cve]), _checks(tag[cve]),
                          {1: _draw(tag[cve], one, first), 2: _draw(tag[cve], two, _ladders())}))
    return out


def _records(targets: list[Target]) -> tuple[list[dict], list[dict]]:
    """The export's draws.jsonl and predictions.jsonl rows for TARGETS."""
    draws = [{"target": t.name, "cve": t.cve, "draw": d, **x["record"]} for t in targets for d, x in t.draws.items()]
    preds = [{"target": t.name, "cve": t.cve, "draw": d, "case": c, **r} for t in targets for d, x in t.draws.items()
             for a, recs in x["arms"].items() if a in x["record"]["arms"] for c, r in recs.items()]
    return draws, preds


@pytest.fixture()
def synthetic(tmp_path, monkeypatch):
    """A synthetic criterion export (jLEMS, Bytecode Viewer, JMRI) in the fresh export's files, its report.md written
    by the scorer's own `render`, the dispositions file and assembly.json's cohort; the scorer's and the criterion's
    loaders return its targets, so neither reads a registry or a data root."""
    from lwt import fresh_criterion as fc
    targets = _targets()
    export, disp = tmp_path / "export", tmp_path / "dispositions.json"
    export.mkdir()
    draws, preds = _records(targets)
    (export / "draws.jsonl").write_text("".join(json.dumps(r) + "\n" for r in draws))
    (export / "predictions.jsonl").write_text("".join(json.dumps(r) + "\n" for r in preds))
    (export / "targets.json").write_text(json.dumps([{"target": t.name, "cve": t.cve} for t in targets]))
    disp.write_text(json.dumps(DISPOSITIONS))
    (export / "assembly.json").write_text(json.dumps({"cohort": {
        "dispositions": DISPOSITIONS, "admitted": [J, B, M], "scored": [J, B, M], "supplementary": False,
        "source": {"path": str(disp), "sha256": file_sha256(disp)}}}))
    (export / "report.md").write_text(sc.render(targets, title="Fresh test scores (D-085)"))
    (tmp_path / "registry" / "private_evaluation").mkdir(parents=True)      # empty: nothing is read from it
    monkeypatch.setattr(sc, "report_targets", lambda paths, files, statuses, schedule: targets)
    monkeypatch.setattr(fc, "load_scored", lambda paths, records, schedule, statuses: targets)
    return SimpleNamespace(tmp=tmp_path, export=export, dispositions=disp, targets=targets,
                           registry=tmp_path / "registry")


def _numbers(t: SimpleNamespace, export: Path | None = None) -> dict:
    import fresh_tables
    out = t.tmp / f"numbers-{len(list(t.tmp.glob('numbers-*')))}"
    assert fresh_tables.main([str(export or t.export), "--registry", str(t.registry), "--out", str(out)]) == 0
    return json.loads((out / "fresh_numbers.json").read_text()) | {"path": out / "fresh_numbers.json"}


def test_synthetic_numbers_agree_with_the_scorers_report_in_each_fit(synthetic):
    body = _numbers(synthetic)
    assert body["report_check"]["mismatches"] == [] and body["report_check"]["compared"] > 300
    assert list(body["cves"]) == [J, B, M] and body["cohort"]["scored"] == [J, B, M]
    cell = {(c, f, s): (e["complete"], e["alerts_unsafe"]) for c, x in body["cves"].items()
            for f, fit in x["fits"].items() for s, e in fit["settings"].items()}
    assert [cell[J, f, "learned"] for f in ("fit1", "fit2")] == [(1, 2), (0, 1)]       # fit 1 is draw 1
    assert [cell[B, f, "v2_top1"] for f in ("fit1", "fit2")] == [(3, 4), (4, 5)]
    assert [cell[M, f, "v2"] for f in ("fit1", "fit2")] == [(2, 3), (4, 5)]
    assert [body["cves"][M]["fits"][f]["settings"]["v2"]["arm"] for f in ("fit1", "fit2")] == ["original",
                                                                                              "scoped_union"]
    total = body["totals"]["settings"]["original"]
    assert {k: total[k] for k in ("draws", "of", "complete", "pairs", "alerts_unsafe", "unsafe")} == {
        "draws": 6, "of": 6, "complete": 12, "pairs": 24, "alerts_unsafe": 18, "unsafe": 30}


def test_a_draw_missing_on_either_side_stops_the_numbers(synthetic, monkeypatch):
    """Review FT-001: the (target, draw) pairs are compared in both directions before anything else, and an export
    with a draw missing is refused, so no total is taken over fewer draws."""
    import fresh_tables
    body = _numbers(synthetic)
    cves = json.loads(json.dumps(body["cves"]))
    del cves[M]["fits"]["fit2"]
    got = fresh_tables.check_report(synthetic.export / "report.md", cves)
    assert len(got["mismatches"]) == 1 and got["mismatches"][0].startswith("draws (target, draw)")
    text = (synthetic.export / "report.md").read_text()
    head = text.index(f"## {M}")
    extra = synthetic.tmp / "extra" / "report.md"                  # the report shows a draw the numbers lack
    extra.parent.mkdir()
    extra.write_text(text[:head] + text[head:].replace("### Draw 2", "### Draw 3\n\n### Draw 2", 1))
    assert fresh_tables.check_report(extra, body["cves"])["mismatches"][0].startswith("draws (target, draw)")
    one = [*synthetic.targets[:2], Target(M, M, None, synthetic.targets[2].variants, synthetic.targets[2].checks,
                                          {1: synthetic.targets[2].draws[1]})]
    monkeypatch.setattr(sc, "report_targets", lambda paths, files, statuses, schedule: one)
    with pytest.raises(SystemExit, match=f"{M} has no draw 2"):
        fresh_tables.main([str(synthetic.export), "--registry", str(synthetic.registry), "--out",
                           str(synthetic.tmp / "out")])
    assert not (synthetic.tmp / "out").exists()


def _swap_fits(cves: dict) -> None:
    """jLEMS's two fits exchanged, each keeping its recorded draw (review FT-011): its ablations tell the fits apart."""
    fits = cves[J]["fits"]
    fits["fit1"], fits["fit2"] = fits["fit2"], fits["fit1"]


def test_each_fit_holds_its_own_draw_in_the_numbers(synthetic):
    """Review FT-011: fit k must hold draw k, or the report check stops before comparing anything else."""
    import fresh_tables
    body = _numbers(synthetic)
    cves = json.loads(json.dumps(body["cves"]))
    _swap_fits(cves)
    got = fresh_tables.check_report(synthetic.export / "report.md", cves)["mismatches"]
    assert got == [f"{J}: fit1 holds draw 2, not draw 1", f"{J}: fit2 holds draw 1, not draw 2"]


@pytest.mark.parametrize("change, check", [
    (lambda t: re.sub(rf"(\| {J} \| 1 \| original \| .* \| \d+ of )(\d+)( \|)",
                      lambda m: m[1] + str(int(m[2]) + 1) + m[3], t, count=1), f"{J} draw 1 original: summary, cases"),
    (lambda t: t.replace("| T00 → T07F | J-anchor | J-t7 |", "| T00 → T07F | J-anchor | J-s1 |", 1),
     f"{J} verified pairs (anchor, twin, family)"),
    (lambda t: re.sub(r"^\| v2 \(selects scoped_union\) \| yes \|", "| v2 (selects builtin) | yes |", t, count=1,
                      flags=re.M), f"{J} draw 1 v2: primary table")])          # the row of a primary table
def test_each_further_number_the_report_shows_is_compared(synthetic, change, check):
    """Review FT-002: the summary's cases, the verified pairs' anchor and twin ids, and the primary table's selected
    arm. (The report's errors are left out: its one Errors column is the maximum over the three label views.)"""
    import fresh_tables
    body = _numbers(synthetic)
    changed = synthetic.tmp / "changed" / "report.md"
    changed.parent.mkdir()
    text = (synthetic.export / "report.md").read_text()
    changed.write_text(change(text))
    assert changed.read_text() != text
    got = fresh_tables.check_report(changed, body["cves"])["mismatches"]
    assert [m.split(": these numbers")[0] for m in got] == [check]


def test_a_draw_where_no_arm_ran_has_no_pair_section_and_passes(synthetic, monkeypatch):
    """Review FT-003: the scorer writes a pair section only for a draw where an arm ran; a target without a verified
    pair whose second draw produced no query is scored as the scorer reports it."""
    import fresh_tables
    target = Target("CVE-X", "CVE-X", None, _variants("X"), _checks("X", pairs=False),
                    {1: _draw("X", ARMS, _ladders()), 2: _draw("X", {}, None, status="no_query")})
    export = synthetic.tmp / "export-x"
    export.mkdir()
    (export / "report.md").write_text(sc.render([target], title="A draw with no query"))
    assert "### Draw 2" in (export / "report.md").read_text()
    monkeypatch.setattr(sc, "report_targets", lambda paths, files, statuses, schedule: [target])
    body = _numbers(synthetic, export)
    assert body["report_check"]["mismatches"] == [] and body["cves"]["CVE-X"]["verified_pairs"] == []
    assert not any(e["ran"] for e in body["cves"]["CVE-X"]["fits"]["fit2"]["settings"].values())


# -- the table generator on the synthetic export ---------------------------------------------------------------------

def _generator():
    if GENERATOR is None:
        pytest.skip("no tables/make_fresh_table.py (set LWT_FRESH_TABLE_GENERATOR)")
    spec = importlib.util.spec_from_file_location("make_fresh_table", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    write, sys.dont_write_bytecode = sys.dont_write_bytecode, True     # nothing written into the report's checkout
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = write
    return module


@pytest.fixture()
def inputs(synthetic):
    """The synthetic export's fresh_numbers.json and both criterion runs, made by the scripts themselves."""
    from lwt import fresh_criterion as fc
    paths = {"numbers": _numbers(synthetic)["path"]}
    for reading in ("installed", "factoring"):
        out = synthetic.tmp / f"criterion-{reading}"
        assert fc.main([str(synthetic.export / "draws.jsonl"), str(synthetic.export / "predictions.jsonl"),
                        "--schedule", str(synthetic.export / "targets.json"), "--dispositions",
                        str(synthetic.dispositions), "--empty-slot", reading, "--out", str(out)]) == 0
        paths[reading] = out / "criterion.json"
    return SimpleNamespace(tmp=synthetic.tmp, **paths)


def _table(paths: SimpleNamespace, **changed) -> dict[str, list[str]]:
    """The generator's table from PATHS (with CHANGED paths), as row label -> cells."""
    files = {k: changed.get(k, getattr(paths, k)) for k in ("numbers", "installed", "factoring")}
    out = paths.tmp / f"table-{len(list(paths.tmp.glob('table-*')))}.tex"
    assert _generator().main(sum(([f"--{k}", str(v)] for k, v in files.items()), []) + ["--out", str(out)]) == 0
    rows = {}
    for line in out.read_text().splitlines():
        if " & " in line and not line.startswith("%"):
            cells = [re.sub(r"\\(cellcolor\{oursrow\}|textbf\{)|\}$", "", c.strip()).rstrip("}").strip()
                     for c in line.removesuffix(r"\\").split(" & ")]
            rows[cells[0]] = [re.sub(r"\\multicolumn\{4\}\{c\}\{", "", c) for c in cells[1:]]
    return rows


def _changed(path: Path, edit) -> Path:
    """A copy of the JSON file PATH with EDIT applied to its body."""
    body = json.loads(path.read_text())
    edit(body)
    out = path.with_name(f"changed-{len(list(path.parent.glob('changed-*')))}-{path.name}")
    out.write_text(json.dumps(body))
    return out


def test_the_table_from_the_synthetic_export(inputs):
    rows = _table(inputs)
    assert rows["Setting"] == ["jLEMS", "Bytecode Viewer", "JMRI", "Unsafe caught"]     # JMRI in QTIWorks' place
    assert rows["QLCoder's query (untouched)"] == ["2, 2", "2, 2", "2, 2", "18/30"]
    assert rows["Empty slot"] == ["0, 0", "0, 0", "0, 0", "30/30"]
    assert rows["Gated built-in rule"] == ["3, 3", "3, 3", "2, 3", "23/30"]
    assert rows["Replace (Stage~6's method)"] == ["1, 0", "0, 1", "1, 1", "10/30"]
    assert rows["The method (extend, then verify)"] == ["4, 4", "4, 4", "2, 4", "28/30"]
    assert rows["Ablation: the offered entry alone (ladder)"] == ["4, 3", "3, 4", "2, 4", "26/30"]
    assert rows["Ablation: the unscoped union (plain)"] == ["3, 3", "3, 4", "3, 3", "30/30"]
    assert rows["Hand-written rule (control)"] == ["4, 4", "4, 4", "4, 4", "30/30"]
    assert rows["The method's selected candidate"] == ["scoped slot, scoped slot", "scoped slot, scoped slot",
                                                       "QLCoder's query, scoped slot", ""]
    assert rows["Item 1: no verified pair lost"] == ["fit 1: yes; fit 2: yes"]
    assert rows["Item 2: a common repair (its pairs)"] == [
        "yes: jLEMS (helper result ignored); Bytecode Viewer (helper result ignored)"]
    assert rows["Item 3, the installed-slot reading (primary)"] == ["fit 1: yes; fit 2: yes"]
    assert rows["Item 3, D-087's reading 5"] == ["fit 1: no; fit 2: yes"]
    assert rows["Decision (installed slot; reading 5)"] == ["pass; fail"]


def test_absent_inputs_print_pend(inputs):
    none = inputs.tmp / "absent.json"
    rows = _table(inputs, numbers=none)
    assert rows["The method (extend, then verify)"] == [r"\pend, \pend"] * 3 + [r"\pend"]
    assert rows["The method's selected candidate"][2] == "QLCoder's query, scoped slot"   # from the criterion
    assert rows["Decision (installed slot; reading 5)"] == ["pass; fail"]
    rows = _table(inputs, factoring=none)
    assert rows["Item 3, D-087's reading 5"] == [r"fit 1: \pend; fit 2: \pend"]
    assert rows["Decision (installed slot; reading 5)"] == [r"pass; \pend"]
    rows = _table(inputs, numbers=none, installed=none, factoring=none)
    assert rows["Setting"] == ["jLEMS", "Bytecode Viewer", "JMRI", "Unsafe caught"]
    assert rows["Decision (installed slot; reading 5)"] == [r"\pend; \pend"]


def _add_record(r: dict) -> None:
    """A criterion run that also read a later predictions file (review FT-004)."""
    later = "/later/predictions.jsonl"
    r["command"] = r["command"].replace(" --schedule", f" {later} --schedule", 1)
    r["inputs"][later] = "0" * 64


def _queue(r: dict) -> None:
    rule = r["reserve_rule"]
    rule["queue"] = [J, QTIWORKS, B]


def _family(r: dict) -> None:
    next(x for x in r["cves"][J]["repairs"] if x["family"] == "T04B")["family"] = "T08F"


def _outcome(r: dict) -> None:
    completes = r["cves"][J]["fits"]["fit1"]["completes"]["original"]
    completes[next(p for p, o in completes.items() if o == "no")] = "unknown"


def _count(n: dict) -> None:
    n["cves"][J]["fits"]["fit1"]["settings"]["original"]["complete"] -= 1


def _repeat(n: dict) -> None:
    """A completed pair counted twice (review FT-007): the count follows its list, which repeats an id."""
    e = n["cves"][J]["fits"]["fit1"]["settings"]["original"]
    e["complete_ids"].append(e["complete_ids"][0])
    e["complete"] += 1


def _bump(key: str):
    """One more unsafe hit, or one more unsafe variant, in jLEMS's fit 1 for QLCoder's query (review FT-015)."""
    def edit(n: dict) -> None:
        n["cves"][J]["fits"]["fit1"]["settings"]["original"][key] += 1
    return edit


def _refused(paths: SimpleNamespace, **changed) -> list[str]:
    """The problems the generator reports for PATHS (with CHANGED paths), having written nothing."""
    files = {k: changed.get(k, getattr(paths, k)) for k in ("numbers", "installed", "factoring")}
    out = paths.tmp / "refused.tex"
    with pytest.raises(SystemExit) as e:
        _generator().main(sum(([f"--{k}", str(v)] for k, v in files.items()), []) + ["--out", str(out)])
    assert not out.exists()
    head, *problems = str(e.value).splitlines()
    assert head == "not written; the inputs disagree:"
    return problems


def _matches(problems: list[str], expected: list[str]) -> bool:
    """Whether PROBLEMS are exactly the EXPECTED ones, each line beginning with one of them in order."""
    return len(problems) == len(expected) and all(p.startswith(x) for p, x in zip(problems, expected))


INSTALLED, FACTORING, BOTH = "criterion (installed): ", "criterion (factoring): ", "the two readings differ "


@pytest.mark.parametrize("which, edit, expected", [
    ("installed", _add_record, [INSTALLED + "its records", BOTH + "in inputs"]),                     # FT-004
    ("installed", lambda r: r["inputs"].update({k: "0" * 64 for k in r["inputs"] if k.endswith("predictions.jsonl")}),
     [INSTALLED + "its records", BOTH + "in inputs"]),
    ("factoring", lambda r: r["inputs"].update({k: "0" * 64 for k in r["inputs"] if k.endswith("targets.json")}),
     [FACTORING + "its schedule", BOTH + "in inputs"]),
    ("installed", lambda r: r.update(statuses=["accepted", "pending"]),                              # FT-005
     [INSTALLED + "its recorded options", BOTH + "in statuses"]),
    ("factoring", lambda r: r.update(one_host=False, command=r["command"] + " --two-hosts"),
     [FACTORING + "its recorded options", FACTORING + "its command's options", BOTH + "in one_host"]),
    ("installed", lambda r: r.update(level="operation"), [INSTALLED + "its recorded options", BOTH + "in level"]),
    ("installed", _queue, [INSTALLED + "queue", INSTALLED + "its places", BOTH + "in reserve_rule"]),  # FT-006
    ("numbers", lambda n: n["cohort"]["dispositions"].update({QTIWORKS: "scored"}),
     ["the export's cohort", INSTALLED + "its dispositions", FACTORING + "its dispositions"]),
    ("numbers", _count, [f"{J} fit1 original: its counts", f"{J} fit1: original prints 1 complete",   # FT-007
                         f"{J} fit1: original prints 1 complete"]),
    ("installed", _outcome, [f"{J} fit1: original's pair outcomes", f"{J} fit1: original prints 2 complete and 0",
                             BOTH + f"on {J} fit1's completes"]),
    ("factoring", _family, [BOTH + f"on {J}'s repairs"]),                                           # FT-008
    ("numbers", lambda n: _swap_fits(n["cves"]), [f"{J}: fit1 holds draw 2", f"{J}: fit2 holds draw 1"]),  # FT-011
    ("installed", lambda r: r.update(fits={"fit1": 2, "fit2": 1}), [INSTALLED + "its fits", BOTH + "in fits"]),
    ("numbers", _repeat, [f"{J} fit1 original: its pair ids repeat", f"{J} fit1: original prints 3 complete",  # FT-007
                          f"{J} fit1: original prints 3 complete"]),
    ("numbers", _bump("alerts_unsafe"), ["original: Unsafe caught sums"]),                          # FT-015
    ("numbers", _bump("unsafe"), [f"{J} fit1 original: 6 unsafe variants", "original: Unsafe caught sums"])])
def test_each_disagreement_stops_the_generator(inputs, which, edit, expected):
    problems = _refused(inputs, **{which: _changed(getattr(inputs, which), edit)})
    assert _matches(problems, expected), problems


def test_the_readings_must_agree_on_the_selected_candidates_and_each_is_checked_as_given(inputs):
    """Review FT-008: with the numbers absent, the selected candidates come from the criterion, which both runs must
    give alike. FT-005: each run is checked as the reading it is given as, so swapped runs are refused."""
    changed = _changed(inputs.factoring, lambda r: r["cves"][J]["fits"]["fit1"]["arms"].update(v2="builtin"))
    problems = _refused(inputs, numbers=inputs.tmp / "absent.json", factoring=changed)
    assert _matches(problems, [BOTH + f"on {J} fit1's arms"]), problems
    problems = _refused(inputs, installed=inputs.factoring, factoring=inputs.installed)
    assert _matches(problems, [INSTALLED + "its recorded options", INSTALLED + "its command's options",
                               FACTORING + "its recorded options", FACTORING + "its command's options"]), problems


def test_a_criterion_that_scores_a_cve_the_numbers_mark_unavailable_is_refused(synthetic, inputs, monkeypatch):
    """Review FT-014: the same export's records, but its predict.json marks JMRI unavailable, so the scorer's report and
    the numbers leave JMRI out, while criterion runs made without that predict.json score it: the generator refuses."""
    import shutil
    targets = [*synthetic.targets[:2], Target(M, M, None, [], [], {}, unavailable="label chain: unavailable (a test)")]
    export = synthetic.tmp / "export-unavailable"
    shutil.copytree(synthetic.export, export)
    (export / "predict.json").write_text(json.dumps({"unavailable": {M: "label chain: unavailable (a test)"}}))
    (export / "report.md").write_text(sc.render(targets, title="Fresh test scores (D-085)"))
    monkeypatch.setattr(sc, "report_targets", lambda paths, files, statuses, schedule: targets)
    body = _numbers(synthetic, export)
    assert body["cves"][M]["unavailable"] and body["report_check"]["mismatches"] == []
    problems = _refused(inputs, numbers=body["path"])
    assert _matches(problems, [f"{M}: criterion (installed) scores it", f"{M}: criterion (factoring) scores it"]), \
        problems
