The query `original.ql` in the current directory detects a path-traversal vulnerability (CWE-22)
in the Java project {repository} ({cve}). The project's fix is in `fix.diff`.

Move the query's notion of a safe path (the checks it treats as making a file path safe, such as
its barriers, sanitizers or guards) into a reusable library file `ContainmentGuard.qll` in the
current directory. The library must define

    predicate isContainmentGuarded(DataFlow::Node node)

which holds for the data-flow nodes the query treats as safe. Then write `integrated.ql`: the
same query, importing `ContainmentGuard` and using `isContainmentGuarded` instead of its own
inlined logic. `integrated.ql` must report exactly what `original.ql` reports. Name nothing after
the project, in names or comments. Use none of these words in a name, alone or as part of one:
safe, unsafe, secure, insecure, vuln, vulnerable, vulnerability, fix, fixed, patch, patched, benign,
malicious, exploit, positive, negative, good, bad, sanitized, unsanitized, label, expected, answer,
groundtruth, truth, cve. Check that both files compile with the CodeQL language server tools.

If the query treats no path as safe, write no files and reply "no safe-path logic".
Otherwise, when you are done, reply with the two file names, one per line.
