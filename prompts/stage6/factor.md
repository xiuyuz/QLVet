The query `original.ql` in the current directory was written for {cve} in the Java project {repository}. The
project's fix is in `fix.diff`.

Move the query's protection logic (the barriers, sanitizers or guards it uses to decide that a data flow is made
safe) into a library file `ContainmentGuard.qll` in the current directory. The library must define

    predicate isContainmentGuarded(DataFlow::Node node)

which holds for the data-flow nodes the query treats as protected. Then write `integrated.ql`: the same query,
importing `ContainmentGuard` and using `isContainmentGuarded` as its barrier in place of its own protection logic.
Change nothing else: sources, sinks, additional flow steps, the select clause and its messages stay exactly as they
are, so that `integrated.ql` reports the same results at the same locations as `original.ql`. Check that both files
compile with the CodeQL language server tools.

If the query has no protection logic, still write both files: `ContainmentGuard.qll` with
`predicate isContainmentGuarded(DataFlow::Node node) {{ none() }}`, and `integrated.ql` using it as its barrier.
When you are done, reply with the two file names, one per line.
