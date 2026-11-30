The query `query.ql` in the current directory was written for {cve} in the Java project {repository}; the
project's fix is in `fix.diff`. The part of the query that decides which data-flow nodes a check protects is the
library `ContainmentGuard.qll`: its predicate `isContainmentGuarded(DataFlow::Node node)` holds for the nodes the
query treats as protected, and the query uses it as its barrier.

Restate that library's logic as a rule of the following form, in a new file `entry.qll` in the current directory:

    predicate recognizes(Expr c, Expr v, DataFlow::Node node) {{ ... }}

    predicate prerequisites(Expr c, Expr v, DataFlow::Node node) {{ ... }}

- `recognizes(c, v, node)` holds when `c` is a check, `v` is the value that the check examines, and `node` is a
  use of that value that the check protects. It states the whole check: what the check is; that `node` is a use of
  the same value as `v`; the reaction that blocks the use when the check fails (a throw or a return, for example);
  and the order, the check taking effect before the use. `recognizes` should also hold when `node` is a read of the
  checked value inside the check itself; such a read is part of the check and does not need to come after it.
- `prerequisites(c, v, node)` holds when the conditions on the checked value that the check relies on, upstream of
  it, are met: for example, a step that puts the value into a normalized form before the check, or an earlier
  validation of it that the check depends on. Nothing that `recognizes` states belongs here. If the check relies on
  no such condition, write

      bindingset[c, v, node]
      predicate prerequisites(Expr c, Expr v, DataFlow::Node node) {{ any() }}

The rule is installed into the query in place of `ContainmentGuard.qll`, as

    predicate isContainmentGuarded(DataFlow::Node node) {{
      exists(Expr c, Expr v | recognizes(c, v, node) and prerequisites(c, v, node))
    }}

so `entry.qll` must not define `isContainmentGuarded` itself. It must stand alone: import only CodeQL's own
libraries (`import java` and `import semmle.code.java.dataflow.DataFlow`, and others such as
`semmle.code.java.controlflow.Guards` as you need them), none of the query's files. You may define helper predicates
and classes. Do not use CodeQL's library sanitizers or barriers (nothing from `semmle.code.java.security`): the rule
states the check itself. Name nothing after the project.

Then write `conditions.txt`: two to five sentences in plain words on what the rule takes as a check, which value the
check examines, which uses it protects and when, and the upstream conditions it relies on (or that it relies on none).

Check that `entry.qll` compiles with the CodeQL language server tools. When you are done, reply with the two file
names, one per line.
