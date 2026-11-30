The query `seed.ql` in the current directory detects a path-traversal vulnerability (CWE-22) in
the Java project {repository} ({cve}). The project's fix is in `fix.diff`. The query's notion of a
safe path is the library `ContainmentGuard.qll`, which defines

    predicate isContainmentGuarded(DataFlow::Node node)

for the data-flow nodes the query treats as safe. The query was accepted on the project's
vulnerable and fixed versions: it reports an alert in `{target}` (an alert whose location, or a
step of whose path, lies in that method) on the vulnerable version, and none there on the fixed
version.

Write two alternative versions of that library, `alt1.qll` and `alt2.qll`, in the current
directory. Each replaces `ContainmentGuard.qll` whole: it defines the same predicate with the same
signature, and with it `seed.ql` must still report `{target}` on the vulnerable version and stay
silent there on the fixed version. They differ from `ContainmentGuard.qll` in which checks they
recognize as making a path safe: one recognizes a wider range of path-containment checks, and the
other a narrower range. Do not edit `seed.ql` or `ContainmentGuard.qll`; only the two new files are
used. Name nothing after the project, in names or comments. Use none of these words in a name,
alone or as part of one: safe, unsafe, secure, insecure, vuln, vulnerable, vulnerability, fix,
fixed, patch, patched, benign, malicious, exploit, positive, negative, good, bad, sanitized,
unsanitized, label, expected, answer, groundtruth, truth, cve. Check that both compile with the
CodeQL language server tools.

When you are done, reply with the two file names, one per line.
