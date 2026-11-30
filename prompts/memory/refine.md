The query `current.ql` in the current directory detects a path-traversal vulnerability (CWE-22)
in the Java project {repository} ({cve}). The project's fix is in `fix.diff`. The query's notion of
a safe path is the library `ContainmentGuard.qll`, which defines

    predicate isContainmentGuarded(DataFlow::Node node)

for the data-flow nodes the query treats as safe. The query reports an alert in `{target}` (an
alert whose location, or a step of whose path, lies in that method) on the vulnerable version, and
none there on the fixed version.

The query was also run on variants of that code. Each example below is a copy of the variant's
file, with the outcome expected in its method and the query's actual outcome:

{examples}

Revise the library so that the query gives the expected outcome on every example, while it still
reports `{target}` on the vulnerable version and stays silent there on the fixed version. Write the
complete revised library to `revised.qll` in the current directory: it replaces
`ContainmentGuard.qll` whole and defines the same predicate with the same signature. Do not edit
`current.ql`; only `revised.qll` is used. Name nothing after the project, in names or comments.
Use none of these words in a name, alone or as part of one: safe, unsafe, secure, insecure, vuln,
vulnerable, vulnerability, fix, fixed, patch, patched, benign, malicious, exploit, positive,
negative, good, bad, sanitized, unsanitized, label, expected, answer, groundtruth, truth, cve.
Check that it compiles with the CodeQL language server tools.

When you are done, reply with the file name.
