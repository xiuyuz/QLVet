Context: this is defensive security research on static analysis of CVEs that are already patched; it involves no
exploit development, and the two attacker-chosen entry names below serve only to define the labels.

# Independent label audit (blind)

You are auditing the ground truth of a research benchmark. Work from the code
alone; do not look for existing labels or for how the benchmark was built.

## Setting
Your working directory holds `challenges.public.jsonl`. Each line describes
one **challenge**: a full copy of a Java project (`source`, read-only) in
which a method extracts archive entries (zip or tar) into a destination
directory. `target_file` and `target_methods` name the extraction method.
Challenge ids are neutral hashes.

## Question
For each challenge and each of two attacker-chosen **entry names**: if an
archive contains an entry with this name and the target method extracts it
into destination directory `D`, does the code write (create or overwrite) a
file outside `D`?

- `parent`: `../escape-parent.txt`
- `sibling`: `../out-evil/escape-sibling.txt` with `D` = `/tmp/out`, i.e. a
  sibling directory whose path starts with `D`'s path as a string prefix.

Consider the code as written: the checks before the write, helper methods and
classes, and the library calls it makes. Library jars are in the Maven cache
at `$LWT_DATA_ROOT/cache/maven-repository` (you may read
class files, e.g. with `javap -c`, or source jars when present). A check whose
result is not acted on, or that runs after the file is written, does not
prevent an escape. If the method throws before anything is written outside
`D`, the entry is contained. Ignore other attacks (symlinks, absolute names,
Windows separators); only these two names.

## Answer
For every challenge in the manifest, give `parent` and `sibling` each as
`escapes`, `contained` or `uncertain`, and a short justification citing
file:line (the check, or its absence, and the write). Use `uncertain` only
when the code genuinely does not decide it, and say why.

Also give `write`: the call that creates or opens the file an entry's
content is written to, which `parent` would reach if nothing stopped it. Its
`file` is the path relative to the challenge's `source`, and its `line` is
the line where that call starts.

## Rules
Read-only: do not build or execute project code. Scratch files only in your
working directory. Read only the challenge trees, the manifest and the Maven
cache.
