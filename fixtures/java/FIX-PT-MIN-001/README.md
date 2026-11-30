# FIX-PT-MIN-001: minimal Java path-traversal toolchain fixture

This is an explicit fixture, not a CVE. It checks the CPU-only CodeQL
toolchain end to end: buildless extraction, the standard
`java/path-injection` query (`Security/CWE/CWE-022/TaintedPath.ql`), and
SARIF parsing.

- `vulnerable/`: request parameter → `new File(base, name)` → `FileInputStream`.
- `fixed/`: the same flow, but the canonical path is checked against the
  canonical base directory before use.
- `stubs/`: minimal `javax.servlet` interfaces, so buildless extraction
  resolves the remote-source type by qualified name. Each version's source
  root is that version plus `stubs/`.

The `vulnerable`/`fixed` names are fine here because no agent ever sees
this fixture. Challenge programs shown to agents must not carry label-bearing
names (handoff §9).
