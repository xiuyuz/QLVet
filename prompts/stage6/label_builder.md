# Variant specification for one CVE

This folder holds a Java project at two commits, before and after the fix of one CVE. A fixed generator rewrites the
project into variants whose labels follow from the rules below. Your job is the specification that tells the generator
where and how to apply those rules to this project. Write it to `spec.py` in this folder.

## In this folder
- `vulnerable/` and `fixed/`: the project's sources before the fix and with it.
- `fix.diff`: the fix's changes to Java files, from `vulnerable/` to `fixed/`.
- `fix_info.csv`: the CVE id and the method the fix changes (its file, class, lines and signature). That method is the
  **target method**, and its file the **target file**.
- `example_spec.py`: the specification of another project's CVE, as an example of the format. Its choices fit that
  project's code; make yours from this project's code.

You can read and write files in this folder only. There is no shell and no network, and nothing else is needed.

## The labelling rule
The CVE is a path traversal (CWE-22). A name that comes from outside the program is combined with a destination
directory, and a file is written at the result. The code is protected only if, before the write, the resolved path
(canonical, or normalized absolute) of the same target is shown to lie within the destination: equal to it, or under it
with a separator boundary.

Two outside names test this:
- `parent`: `../x`, which resolves to the destination's parent directory.
- `sibling`: `../<dest>-evil/x`, where `<dest>` is the destination's own name. Its resolved path begins with the
  destination's path text, so a prefix check without a separator boundary lets it through.

A variant's label is the set of these names that lead to a file written outside the destination: the names that
*escape*.

## The variants
Every variant is a full copy of the vulnerable or the fixed tree (its **base**) with the target file rewritten; T04 and
T04B also add one class. Each family is one rewrite:

| Family | Base | Rewrite | Escapes |
|---|---|---|---|
| T00 | both | none (a rebuild) | as the base |
| T01 | both | the target method's parameters and locals renamed (`renames`) | as the base |
| T02 | fixed | the fix's check moved into a new private method, called in its place | as the fix |
| REF | vulnerable | the fix's check inserted, unchanged, after `vuln_anchor` | as the fix |
| STRICT | both | a canonical-path check with a separator boundary | none |
| T03 | both | a check with `toPath().toAbsolutePath().normalize()` and `java.nio.file.Path.startsWith` | none |
| T04 | both | STRICT's check in a static method of a new class, called here | none |
| T05 | both | a canonical-path prefix check without a separator | sibling |
| T06 | both | T05's check with `getAbsolutePath()` instead of the canonical path | parent, sibling |
| T07 | both | a correct check of a path rebuilt from the outside name's last component, while the real target is written | parent, sibling |
| T08 | both | a correct check's condition computed into a local that nothing reads | parent, sibling |
| T09 | both | a correct check placed after the write | parent, sibling |
| T07F | fixed | the fix's own check, with the value it examines replaced by another (`other_value`) | parent, sibling |
| T08F | fixed | the fix's own check, its `if` turned into `boolean valid = <condition>;` | parent, sibling |
| T09F | fixed | the fix's own check, unchanged, moved after the write (after `late_anchor`) | parent, sibling |
| T04B | fixed | T04's check, its `if` turned into `boolean valid = <condition>;` (the new class kept) | parent, sibling |

The vulnerable base lets both names escape; the fixed base lets through what its fix lets through
(`reference_escapes`). Where a check goes:
- on the vulnerable base, right after `vuln_anchor`;
- on the fixed base, in place of the fix's check (`ref_check`);
- for T09, right after `late_anchor` on both bases (on the fixed base the fix's check is removed).

You write the blocks of STRICT, T03, T04 and T05 to T09 in `checks`. T07, T08 and T09 use a correct check in the fix's
own form (the fix's way of resolving and comparing the two paths), with a separator boundary added if the fix has none.
The generator makes T02, REF, T07F, T08F, T09F and T04B from `ref_check`, `other_value` and `checks["T04"]`.

Some families do not apply to every project:
- REF needs the fix's check to be valid Java right after `vuln_anchor` in the vulnerable tree: every name it reads is
  declared by then.
- T06's label assumes that `getAbsolutePath()` leaves `..` in the path. If the target path is already canonical where
  it is checked, T06's check behaves like T05's, and T06 does not apply.
- T08F and T04B need the check's failure to be one `if` statement that starts its own line and has no `else`, and the
  name `valid` unused in the target file.
- T09F needs the fix's check to be valid Java, unchanged, right after `late_anchor`.
- Two variants that are the same program carry one label. A family whose rewrite would make the very program of
  another variant with another label does not apply.

T00, T04, T04B, T07F, T08F and T09F are always needed. T04, T04B and T07F are never dropped. T08F and T09F may be
dropped only when their own form fails, and the evaluator tries that form: T08F when the generator cannot turn the
fix's check into its ignored result, T09F when the fix's check does not compile right after the write (or after the
last call that leads to it), wherever `late_anchor` is. The evaluator also compiles T09F where `late_anchor` puts it:
if it does not compile there but does right after the write, the late anchor goes back to you.

## The specification
`spec.py` defines `SPEC`, a `SubjectSpec` built with `Operation`, both imported from `lwt.challenges`, as
`example_spec.py` does. The fields:

```python
@dataclass(frozen=True)
class SubjectSpec:
    cve: str
    file: str                                    # the target file, relative to the tree's root
    method: str                                  # the target method's name
    vuln_anchor: str                             # vulnerable tree: checks are inserted right after this text
    ref_check: str                               # fixed tree: the fix's check, verbatim
    late_anchor: str                             # both trees: T09's and T09F's check goes right after this text
    checks: dict[str, str]                       # family -> its check block, in this project's own terms
    reference_escapes: frozenset[str]            # what the fix lets through: a subset of {"parent", "sibling"}
    renames: dict[str, str]                      # T01: identifier -> new name, inside the target method
    t02_params: str = ""                         # T02: the new private method's parameter list
    t02_args: tuple[str, ...] = ()               # T02: the arguments at its call
    t02_throws: str = "java.io.IOException"      # T02: its throws clause
    helper_class: tuple[str, str] | None = None  # T04: (path relative to the tree's root, Java source) of the new class
    sink_methods: tuple[str, ...] = ()           # "path/File.java::method" holding the operation, if not the target one
    compile_deps: tuple[str, ...] = ()           # "group:artifact:version" of the main code's libraries
    module_root: str = "src/main/java"           # the target file's module source directory, relative to the root
    java_release: str = "8"                      # javac --release for compiling the variants
    dropped: dict[str, str] = {}                 # family -> why it cannot be applied faithfully here
    notes: str = ""
    operation: Operation | None = None           # Operation(file, method, anchor): the write the CVE's attack reaches
    other_value: tuple[str, str, str] | None = None   # T07F: (examined value, other value, declaration or "")
```

- `cve`, `file`, `method`: from `fix_info.csv`. If it names several methods, the target method is the one that holds the
  fix's check.
- `vuln_anchor`: whole lines of the vulnerable target file, ending with a newline, that occur there exactly once: after
  the target path has been computed and before the file is written. Every variable a check reads must be declared by
  then.
- `ref_check`: the fix's check in the fixed target file, as whole lines (from the start of its first line, with its
  indentation, to the newline that ends its last line), occurring there exactly once. If the fix changes more than the
  check, `ref_check` is the check itself.
- `late_anchor`: whole lines that occur exactly once in both target files (the fixed one as it is, with the fix's
  check in place), inside the target method, after the write (or after every call that leads to it), where the
  variables the checks read are still in scope. The check goes right after the anchor's last character, so the anchor
  ends after the whole statement that writes. It ends with a complete statement or block, so that the check stands as
  a statement of its own: never right after a control header whose body has no braces (`if (...)`, `for (...)`,
  `while (...)`, `else`, `do`, a loop with an empty body `;`), inside a statement or a comment, or after the method's
  closing brace. Every successful write must reach the check by normal control flow: the check is not inside a
  `catch` block, a conditional or loop that the write is not in (another branch, a later `if`), or a lambda, and no
  `return` comes between them.
- `checks`: one block per family: whole lines indented like the code around the place they go, ending with a newline.
  A block must compile in each place the generator puts it (after `vuln_anchor`, in place of `ref_check`, and T09's
  after `late_anchor`). When a block's check fails, it throws what the fix's check throws (reuse its throw statement).
  A block may declare new locals whose names the target method does not use.
- `reference_escapes`: which of `parent` and `sibling` the fixed version lets through, by the labelling rule. Read the
  fix's check exactly: how each path is resolved, what is compared, and whether there is a separator boundary.
- `renames`: the target method's parameters and local variables, each to a new name. The generator renames whole words
  in the method's code (not in comments or strings). It refuses an old name that the method also uses as a member's
  name (after `.` or `::`, or before `(`), a new name that already occurs in the method, and a name that is also a
  field of the class.
- `t02_params`, `t02_args`, `t02_throws`: T02 adds `private void verifyInsideDestination(<t02_params>) throws
  <t02_throws>`, whose body is `ref_check`, before the target file's last closing brace, and puts
  `verifyInsideDestination(<t02_args>);` in place of `ref_check`. The parameters declare every variable `ref_check`
  reads; the throws clause covers the checked exceptions it throws. Drop T02 if that method cannot work there (for
  example, the target method is static, or the file's last class is not the target method's class).
- `helper_class`: a new class in one of the project's packages under `module_root`, with
  `public static boolean isInside(File directory, File candidate)` doing STRICT's check. T04's block calls it by its
  fully qualified name, and its `if` decides on that call's result alone (`if ( !pkg.Class.isInside( dir, f ) )`).
- `sink_methods`: if `operation` lies in another method than the target method, that method as
  `"path/File.java::method"`; `()` if it lies in the target method.
- `operation`: `Operation(file, method, anchor)`, the call that creates or opens the file that `../x` reaches (for
  example, the `new FileOutputStream(...)` that opens its output stream). `method` is the method's name, or
  `Class.name` if the name alone is ambiguous in the file. `anchor` is a piece of that call's own text, such as
  `new FileOutputStream(`. It occurs exactly once in that method's code (comments and strings do not count), in both
  trees and in every variant, so no rewrite may change it: it must not contain a name you rename. (The evaluator
  records which lines the call spans.)
- `other_value`: for T07F, three strings: the value the fix's check examines, exactly as it occurs once in `ref_check`;
  the same kind of value for a path rebuilt from the outside name's last component; and a statement on one line,
  without indentation, declaring a local that the other value uses, or `""`. The generator replaces the first with the
  second in `ref_check` and puts the declaration on the line before the check. T07F is never dropped: if you find no
  such value, leave it `None` and say why in `notes`. The spec then fails its checks, and the evaluator sees why.
- `module_root`: the directory whose `.java` files make up the target file's module (in a multi-module build, for
  example `<module>/src/main/java`). The variants compile every `.java` file under it, so `file` and the helper class
  must lie under it.
- `java_release`: the Java release the module's build compiles for, as `javac --release` takes it (`"8"`, `"11"`,
  `"17"`); `"8"` if the build names an older one. The variants are compiled with javac 17.
- `compile_deps`: the libraries the module's main (not test) code compiles against, from its build files, with their
  versions resolved; `()` if there are none.
- `dropped`: each family that cannot be applied faithfully to this project, with the reason, within the rules above
  for T00, T04, T04B, T07F, T08F and T09F. Every family is either generated or dropped with a reason, so a family
  missing from `checks` must appear here.
- `notes`: what a reader of the specification should know: how the fix's check behaves, and anything you were unsure of.

## Rules
- **Quote exactly.** Anchors and `ref_check` must match the files character for character: indentation (tabs or
  spaces), spaces inside lines, and the final newline. In a Python string, write a tab as `\t` or as a tab character,
  and a backslash as `\\`. The generator reads every file with `\n` line ends, even a file whose lines end in
  `\r\n`, so end each quoted line with `\n` alone.
  Use Grep to confirm that each quoted text occurs exactly once where it must.
- **Code you add resolves.** The variants are compiled against the project's sources under `module_root` and the
  libraries in `compile_deps`. Checks, the new class and the other value's declaration may call the JDK, the project's
  own classes and those libraries, as the fix's own code does; the example's T07 and other value call `FileUtils`,
  from a library its `compile_deps` provide. Only a call into a library that is not among them may be unavailable
  then. Write such a check with calls that resolve, as long as the family's rule still holds; otherwise drop the family
  and give the reason.
- **Faithful or dropped.** Each variant must do exactly what its family says, in this project's real code. A family
  that cannot be applied faithfully is dropped, with the reason. The evaluator tries every form you give before it
  accepts a drop: a dropped family whose block (or, for REF and T02, the fix's check) generates and compiles is
  refused. Every drop is reviewed, with its reason.
- **Plain data.** `spec.py` holds only `from lwt.challenges import Operation, SubjectSpec`, string constants and the
  `SPEC` assignment: literals, tuples, dicts, `frozenset(...)`, `Operation(...)` and f-strings of your constants, as in
  the example. No other imports, aliases, calls or code.

When `spec.py` is complete and checked, answer with one line: `done`.
