`entry.qll` in the current directory is a rule written for the query `query.ql` ({cve}, Java project
{repository}; the project's fix is in `fix.diff`), in this form:

    predicate recognizes(Expr c, Expr v, DataFlow::Node node)
    predicate prerequisites(Expr c, Expr v, DataFlow::Node node)

`recognizes(c, v, node)` holds when `c` is a check, `v` is the value that the check examines, and `node` is a use of
that value that the check protects. It states the whole check: what the check is; that `node` is a use of the same
value as `v`; the reaction that blocks the use when the check fails; and the order, the check taking effect before
the use. `recognizes` should also hold when `node` is a read of the checked value inside the check itself; such a read
is part of the check and does not need to come after it. `prerequisites(c, v, node)` holds when the conditions on the
checked value that the check relies on, upstream of it, are met (a step that puts the value into a normalized form
before the check, or an earlier validation of it); nothing that `recognizes` states belongs there, and it is
`bindingset[c, v, node]` with `any()` if there is no such condition. `conditions.txt` describes the rule in words.
The rule is installed as the query's `ContainmentGuard.qll` (the copy in the current directory), whose predicate

    predicate isContainmentGuarded(DataFlow::Node node) {{
      exists(Expr c, Expr v | recognizes(c, v, node) and prerequisites(c, v, node))
    }}

is the query's barrier.

The rule was tried on small programs made from the fix. Each program is checked by one fixed query: taint flow from
the input parameter of the program's method to the arguments of the call on the given line, with
`isContainmentGuarded` as the only barrier. An alert on a line means that the rule does not protect that call.

{feedback}

Revise `entry.qll` so that each of these programs gets its expected outcome, and update `conditions.txt` if what it
says changes. Keep the form and the division between the two predicates: define `recognizes` and `prerequisites`, do
not define `isContainmentGuarded`, import only CodeQL's own libraries, use nothing from `semmle.code.java.security`,
and name nothing after the project. Only `entry.qll` and `conditions.txt` are used. Check that `entry.qll` compiles
with the CodeQL language server tools. When you are done, reply with the two file names, one per line.
