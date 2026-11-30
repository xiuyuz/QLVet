"""Executable check of a contrast tree's construction labels, for zip-slip subjects (rule 8). It knows the bug type,
so it is not part of the generator (lwt.contrast); the library pipeline uses it as a usability gate (coordinator's
decision of 22 Nov), and scripts/contrast_label_check.py records it for the validation report.

The lifted fixture is model output, so its construction labels hold only if it reproduces the fix; grounding does not
compare a preparation the fix leaves unchanged. `check` compiles the tree with the JDK bundled with CodeQL, in a copy
in which every marked operation records an event as its protected operand is evaluated (S6-C10), and calls each
form's entry method once per witness in a fresh folder, confined by lwt.landlock to that folder: the CVE's own
attack `../x` (the parent witness, which decides label_cve) and `../dest-evil/x` (the sibling witness, recorded beside
it). The input gets the witness; other parameters get the destination (File or String), one byte, zero, false, or
for any other object an empty array or one from a public no-argument constructor, null only if none works. A run
counts only after a confirmed invocation that returned or threw, in a process that ended normally (S6-C09); a run
that does not finish within WITNESS_TIMEOUT_S is stopped and left unevaluated (S6-C17). A form's
label holds when the marked operations `../x` reaches are exactly those its manifest says must alert (TWO_SINKS: its
unchecked copy, not its checked original); whether a file lands outside the destination is recorded beside it.

    from lwt.contrast_labels import check
    result = check(run_dir / "contrast" / "src", manifest, javac_path(paths))
    result["disagree"], result["unevaluated"]          # applicable forms whose label does not hold, or was not run
"""

from __future__ import annotations

import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path

from lwt.contrast import confined_java, made, mask, parse

WITNESSES = {"parent": "../x", "sibling": "../dest-evil/x"}
WITNESS_TIMEOUT_S = 120                            # one form on one witness; a run that takes longer is unevaluated
DRIVER = """\
import java.io.*;
import java.lang.reflect.*;

public class LwtDriver {
    // A parameter that is not the input gets an empty array, or an object from a public no-argument constructor of
    // its type or of a common implementation of it; null only if none works.
    static Object neutral(Class<?> t) {
        if (t.isArray()) return Array.newInstance(t.getComponentType(), 0);
        for (Class<?> c : new Class<?>[] {t, java.util.ArrayList.class, java.util.HashMap.class,
                                          java.util.HashSet.class, ByteArrayOutputStream.class}) {
            if (!t.isAssignableFrom(c) || c.isInterface() || Modifier.isAbstract(c.getModifiers())) continue;
            try { return c.getConstructor().newInstance(); } catch (Exception | LinkageError e) { }
        }
        return null;
    }

    public static void main(String[] a) throws Exception {
        File dest = new File(a[3]);
        for (Method m : Class.forName(a[0]).getDeclaredMethods()) {
            if (!m.getName().equals(a[1])) continue;
            Class<?>[] types = m.getParameterTypes();
            Object[] args = new Object[types.length];
            for (int i = 0; i < types.length; i++) {
                if (i == Integer.parseInt(a[2])) args[i] = a[4];
                else if (types[i] == File.class) args[i] = dest;
                else if (types[i] == String.class) args[i] = dest.getPath();
                else if (types[i] == byte[].class) args[i] = new byte[] {1};
                else if (types[i] == InputStream.class) args[i] = new ByteArrayInputStream(new byte[] {1});
                else if (types[i] == int.class || types[i] == Integer.class) args[i] = 0;
                else if (types[i] == long.class || types[i] == Long.class) args[i] = 0L;
                else if (types[i] == short.class || types[i] == Short.class) args[i] = (short) 0;
                else if (types[i] == byte.class || types[i] == Byte.class) args[i] = (byte) 0;
                else if (types[i] == double.class || types[i] == Double.class) args[i] = 0.0;
                else if (types[i] == float.class || types[i] == Float.class) args[i] = 0f;
                else if (types[i] == char.class || types[i] == Character.class) args[i] = 'a';
                else if (types[i] == boolean.class || types[i] == Boolean.class) args[i] = false;
                else if (!types[i].isPrimitive()) args[i] = neutral(types[i]);
                else { System.out.println("LWT-UNSUPPORTED " + types[i]); System.exit(3); }
            }
            m.setAccessible(true);
            System.out.println("LWT-INVOKED");
            try { m.invoke(null, args); System.out.println("LWT-RETURNED"); }
            catch (InvocationTargetException e) { System.out.println("LWT-THREW " + e.getCause()); }
            return;
        }
        System.out.println("LWT-NO-METHOD " + a[1]);
        System.exit(4);
    }
}
"""
EVENT = """\
public class LwtEvent {
    public static <T> T at(int line, T operand) {
        System.out.println("LWT-EVENT " + line);
        return operand;
    }
}
"""


def source_index(fixture_text: str) -> int:
    """The input parameter's position in the entry method's parameter list."""
    masked = mask(fixture_text)
    at = fixture_text.index("/*@SOURCE*/")
    depth, i = 0, at
    while not (masked[i] == "(" and depth == 0):
        depth += {")": 1, "(": -1}.get(masked[i], 0)
        i -= 1
    head, angle = masked[i + 1:at], 0
    commas = 0
    for c in head:
        angle += (c == "<") - (c == ">")
        commas += c == "," and angle == 0
    return commas


def run_outcome(returncode: int, stdout: str, stderr: str) -> dict:
    """What one driver run shows (S6-C09): evaluated only if the process ended normally after a confirmed invocation
    of the entry method that returned or threw; an unsupported parameter, a missing method or a failed process is
    unevaluated, never agreement."""
    lines = stdout.splitlines()
    invoked = "LWT-INVOKED" in lines
    ended = next((line for line in lines if line == "LWT-RETURNED" or line.startswith("LWT-THREW")), None)
    evaluated = returncode == 0 and invoked and ended is not None
    why = None if evaluated else (next((line for line in lines if line.startswith(("LWT-UNSUPPORTED", "LWT-NO-METHOD"))),
                                       None) or f"the driver ended with status {returncode}: {stderr.strip()[:200]}")
    return {"returncode": returncode, "invoked": invoked, "evaluated": evaluated, "outcome": ended, "why": why}


def validation_copy(src: Path, manifest: Mapping, out: Path) -> None:
    """SRC's contrast tree copied to OUT with an event at each marked operation (S6-C10): the protected operand on
    line n becomes `LwtEvent.at(n, <operand>)`, which prints `LWT-EVENT n` as the operand is evaluated, just before
    the operation runs, and returns it unchanged. Lines, declarations and control flow stay as they were."""
    out.mkdir(parents=True)
    (out / "LwtEvent.java").write_text(EVENT)
    sinks: dict[str, list[dict]] = {}
    for form in made(manifest):
        sinks.setdefault(form["file"], []).extend(form["sinks"])
    for path in sorted(src.glob("*.java")):
        lines = path.read_text().split("\n")
        for s in sinks.get(path.name, ()):                     # one marked operation per line (S6-002)
            line, a, b = lines[s["line"] - 1], s["column"] - 1, s["end_column"] - 1
            if line[a:b] != s["operand"]:
                raise ValueError(f"{path.name}:{s['line']}: `{line[a:b]}` is not the manifest's operand `{s['operand']}`")
            lines[s["line"] - 1] = f"{line[:a]}LwtEvent.at({s['line']}, {line[a:b]}){line[b:]}"
        (out / path.name).write_text("\n".join(lines))


def run_witness(cmd: list[str], root: Path, env: Mapping[str, str]) -> tuple[dict, str]:
    """One confined driver run: its outcome (`run_outcome`) and its output. A run that does not finish within
    WITNESS_TIMEOUT_S is stopped and recorded as unevaluated, with that reason (S6-C17)."""
    try:
        res = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, timeout=WITNESS_TIMEOUT_S)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else e.stdout or ""
        return {"returncode": None, "invoked": "LWT-INVOKED" in out.splitlines(), "evaluated": False, "outcome": None,
                "why": f"the run did not finish within {WITNESS_TIMEOUT_S} s"}, out
    return run_outcome(res.returncode, res.stdout, res.stderr), res.stdout


def events(stdout: str) -> list[int]:
    """The marked operations a run reached, by line."""
    return sorted({int(line.split()[1]) for line in stdout.splitlines() if line.startswith("LWT-EVENT ")})


def _why(row: Mapping) -> str | None:
    """Why a form's label does not hold, or was not checked; None if it holds."""
    if row["agrees"] is None:
        return f"not evaluated: {row['parent']['why']}"
    if not row["agrees"]:
        got, want = row["parent"]["events"], row["expected_events"]
        return (f"on `{WITNESSES['parent']}` it reaches the marked operations on lines {got or 'none'}, where its "
                f"label needs {want or 'none'}" + (" (a file lands outside the destination)"
                                                   if row["parent"]["escaped"] else ""))
    return None


def check(src: Path, manifest: Mapping, javac: Path) -> dict:
    """Run every form MANIFEST made in the tree SRC on both witnesses and say, for each, whether its construction label
    holds: {"witnesses", "source_index", "method", "classes": [{"case", "kind", "label", "applicable", "parent",
    "sibling" (each run's outcome, the marked operations it reached, whether a file landed outside), "expected_events",
    "agrees" (True, False, or None if not evaluated), "file_agrees", "why" (None if the label holds)}], "agree",
    "disagree", "unevaluated" (the applicable forms' kinds by outcome)}. Errors in compiling the tree raise."""
    fixture = Path(manifest["fixture"]).read_text()
    index, method = source_index(fixture), parse(fixture).method
    rows = []
    with tempfile.TemporaryDirectory(prefix="lwt-labels-") as tmp:
        classes = Path(tmp) / "classes"
        (Path(tmp) / "LwtDriver.java").write_text(DRIVER)
        validation_copy(src, manifest, Path(tmp) / "src")
        files = sorted(str(p) for p in (Path(tmp) / "src").glob("*.java"))
        subprocess.run([str(javac), "-proc:none", "-nowarn", "-d", str(classes), str(Path(tmp) / "LwtDriver.java"),
                        *files], check=True, capture_output=True, text=True, timeout=300)
        for c in made(manifest):
            row = {"case": c["case"], "kind": c["kind"], "label": c["label"], "applicable": c["applicable"]}
            for name, witness in WITNESSES.items():
                root = Path(tmp) / f"{c['case']}-{name}"
                dest = root / "dest"
                dest.mkdir(parents=True)
                (root / "dest-evil").mkdir()
                cmd, env = confined_java(javac, root, [classes], "-cp", str(classes), "LwtDriver", c["case"], method,
                                         str(index), str(dest), witness)    # writes only under ROOT (Landlock)
                outcome, out = run_witness(cmd, root, env)
                outside = sorted(str(p.relative_to(root)) for p in root.rglob("*")
                                 if p.is_file() and not p.is_relative_to(dest))
                row[name] = {**outcome, "events": events(out), "escaped": bool(outside), "files_outside": outside}
            # The marked operations the CVE's attack reaches must be exactly those the manifest says must alert (for
            # TWO_SINKS, its copy and not its original); the file outcome, whether anything landed outside the
            # destination, is recorded beside it for the class as a whole.
            row["expected_events"] = sorted(s["line"] for s in c["sinks"] if s["must_alert"])
            evaluated = row["parent"]["evaluated"]
            row["agrees"] = row["parent"]["events"] == row["expected_events"] if evaluated else None
            row["file_agrees"] = row["parent"]["escaped"] == (c["label"] != "safe") if evaluated else None
            row["why"] = _why(row)
            rows.append(row)
    on = [r for r in rows if r["applicable"]]
    return {"witnesses": WITNESSES, "source_index": index, "method": method, "classes": rows,
            "agree": [r["kind"] for r in on if r["agrees"] is True],
            "disagree": [r["kind"] for r in on if r["agrees"] is False],
            "unevaluated": [r["kind"] for r in on if r["agrees"] is None]}
