The query `current.ql` in the current directory detects a path-traversal vulnerability (CWE-22)
in the Java project {repository} ({cve}). The project's fix is in `fix.diff`. The query reports
an alert in `{target}` (an alert whose location, or a step of whose path, lies in that method) on
the vulnerable version, and none there on the fixed version.

The query was also run on variants of that code. Each example below is a copy of the variant's
file, with the outcome expected in its method and the query's actual outcome:

{examples}

Revise the query so that it gives the expected outcome on every example, while it still reports
`{target}` on the vulnerable version and stays silent there on the fixed version. Write the
complete revised query to `revised.ql` in the current directory, and check that it compiles with
the CodeQL language server tools.

When you are done, reply with the file name.
