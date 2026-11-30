The query `seed.ql` in the current directory detects a path-traversal vulnerability (CWE-22) in
the Java project {repository} ({cve}). The project's fix is in `fix.diff`. The query was accepted
on the project's vulnerable and fixed versions: it reports an alert in `{target}` (an alert whose
location, or a step of whose path, lies in that method) on the vulnerable version, and none there
on the fixed version.

Write two alternative queries, `alt1.ql` and `alt2.ql`, in the current directory. Each must be a
complete query that also reports `{target}` on the vulnerable version and stays silent there on
the fixed version, but that differs from `seed.ql` in what it treats as a safe, sanitizing check,
or in its sources or sinks. For example, one alternative may accept a wider range of
path-containment checks as safe, and the other a narrower range. Check that both compile with the
CodeQL language server tools.

When you are done, reply with the two file names, one per line.
