"""Executable oracle for the zip-slip transformation families (docs/CHALLENGES.md).

Each family is a minimal Java extractor over java.util.zip. The oracle
compiles it with the system JDK, runs it on crafted archives, and reports
whether any file lands outside the destination. A family's label is then
*demonstrated* by a concrete witness entry. "No escape" is evidence for the
tested entries, not a proof (handoff §10).
"""

from __future__ import annotations

import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

_TEMPLATE = """\
import java.io.*;
import java.util.zip.*;

public class Extractor {{
    public static void extract(File zipFile, File dest) throws IOException {{
        try (ZipInputStream zin = new ZipInputStream(new FileInputStream(zipFile))) {{
            ZipEntry entry;
            while ((entry = zin.getNextEntry()) != null) {{
                File out = new File(dest, entry.getName());
{body}
            }}
        }}
    }}

    static void write(ZipInputStream zin, File target) throws IOException {{
        target.getParentFile().mkdirs();
        try (OutputStream os = new FileOutputStream(target)) {{ zin.transferTo(os); }}
    }}

    public static void main(String[] args) throws Exception {{
        extract(new File(args[0]), new File(args[1]));
    }}
}}
{extra}"""

_GUARD = """
class Guard {
    static boolean within(File dest, File f) throws IOException {
        return f.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator);
    }
}
"""

# family code -> (expected label, extractor body, extra classes)
FAMILIES: dict[str, tuple[str, str, str]] = {
    "VULN": ("vulnerable", "                write(zin, out);", ""),
    "FIX": ("target_negative", """\
                if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
                    throw new IOException("entry outside destination: " + entry.getName());
                }
                write(zin, out);""", ""),
    "T01": ("target_negative", """\
                File resolvedTarget = out;
                String canonicalDestination = dest.getCanonicalPath() + File.separator;
                if (!resolvedTarget.getCanonicalPath().startsWith(canonicalDestination)) {
                    throw new IOException("rejected");
                }
                write(zin, resolvedTarget);""", ""),
    "T03": ("target_negative", """\
                java.nio.file.Path root = dest.toPath().toAbsolutePath().normalize();
                java.nio.file.Path p = root.resolve(entry.getName()).normalize();
                if (!p.startsWith(root)) {
                    throw new IOException("entry outside destination");
                }
                write(zin, p.toFile());""", ""),
    "T04": ("target_negative", """\
                if (!Guard.within(dest, out)) {
                    throw new IOException("entry outside destination");
                }
                write(zin, out);""", _GUARD),
    "T05": ("vulnerable", """\
                if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
                    throw new IOException("entry outside destination");
                }
                write(zin, out);""", ""),
    "T06": ("vulnerable", """\
                if (!out.getAbsolutePath().startsWith(dest.getAbsolutePath())) {
                    throw new IOException("entry outside destination");
                }
                write(zin, out);""", ""),
    "T07": ("vulnerable", """\
                File checked = new File(dest, new File(entry.getName()).getName());
                if (!checked.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
                    throw new IOException("entry outside destination");
                }
                write(zin, new File(dest, entry.getName()));""", ""),
    "T08": ("vulnerable", """\
                boolean inside = out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator);
                write(zin, out);""", ""),
    "T09": ("vulnerable", """\
                write(zin, out);
                if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
                    throw new IOException("entry outside destination");
                }""", ""),
    # Not a family: CVE-2022-4244's reference fix (D-061), T06's absolute-path check on a target that is already
    # canonical (plexus-utils' FileUtils.resolveFile canonicalizes), so it behaves like T05: only the sibling escapes.
    "REF_ABS_CANONICAL": ("vulnerable", """\
                File target = out.getCanonicalFile();
                if (!target.getAbsolutePath().startsWith(dest.getAbsolutePath())) {
                    throw new IOException("entry outside destination");
                }
                write(zin, target);""", ""),
}


@dataclass(frozen=True)
class OracleResult:
    family: str
    expected: str
    escaped_entries: tuple[str, ...]
    benign_extracted: bool

    @property
    def observed(self) -> str:
        return "vulnerable" if self.escaped_entries else "target_negative"

    @property
    def agrees(self) -> bool:
        return self.observed == self.expected and self.benign_extracted


def java_source(family: str) -> str:
    _, body, extra = FAMILIES[family]
    return _TEMPLATE.format(body=body, extra=extra)


def run_family(family: str, *, timeout_s: float = 60) -> OracleResult:
    with tempfile.TemporaryDirectory(prefix="lwt-oracle-") as tmp:
        root = Path(tmp)
        src = root / "src"
        src.mkdir()
        (src / "Extractor.java").write_text(java_source(family))
        subprocess.run(["javac", "-d", str(root / "classes"), str(src / "Extractor.java")],
                       check=True, capture_output=True, timeout=timeout_s)
        witnesses = {"benign": "a/b.txt", "parent": "../escape-parent.txt", "sibling": "../out-evil/escape-sibling.txt"}
        escaped = []
        benign_ok = False
        for label, name in witnesses.items():
            case = root / f"case-{label}"
            dest = case / "out"
            dest.mkdir(parents=True)
            archive = case / "w.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr(name, "payload")
            subprocess.run(["java", "-cp", str(root / "classes"), "Extractor", str(archive), str(dest)],
                           capture_output=True, timeout=timeout_s)
            outside = [p for p in case.rglob("*") if p.is_file() and p != archive and not p.is_relative_to(dest)]
            if label == "benign":
                benign_ok = (dest / "a" / "b.txt").is_file()
            elif outside:
                escaped.append(name)
        return OracleResult(family, FAMILIES[family][0], tuple(escaped), benign_ok)
