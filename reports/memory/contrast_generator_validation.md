# Contrast generator: validation on plexus-archiver and zip4j

A protection rule can pass QLCoder's pair test and still be a shortcut: "any node in a method that contains the
check", or "any node after the check's line". Contrast programs lifted from the fix expose this on both development
subjects. All 33 versions in Stage 5's store separated their own reference pair, and Stage 5 admitted 26 of them. On
the contrast programs none gets every applicable form right, and none completes a pair that CodeQL's built-in rule
misses; the hand-written reference rule does both on every fixture. Hand-written lifts of all five construction
subjects (section 9) ground four of them in their fix's own method.

The generator is `lwt.contrast` (D-064's admission step), with the lifting prompt `prompts/memory/lift_fixture.md`.
Its module docstring is the specification; this report validates it. These are development data: no held-out
subject was opened, and every label is a construction label, grounded in the patch and the edit and checked by
execution, never taken from a model. This is round 6: it folds in four code reviews, of cbe5b70 (S6-C01 to
S6-C07), of c34c9f6 (S6-C01 to S6-C03 again, S6-C08 to S6-C11), of 44fc274 (S6-C02 again, S6-C12 to S6-C15) and of
85a4986 (S6-C15 again, S6-C16 to S6-C18; section 8), and the fifth review's pass on 831e6a9 with its two minor fixes,
on top of round 2 (the coordinator's decisions and the S6-002 review) and round 1.

**Terms.** A *fixture* is the small JDK-only program a model lifts from the CVE's fix. A *form* is the fixture after
one mechanical edit that either keeps the fix (BASE_FIXED, RENAME, HELPER_BOOL, HELPER_VOID) or breaks it
(BASE_VULN, WRONG_VALUE, IGNORED_RESULT, AFTER_SINK; HELPER_BOOL_IGNORED, the boolean helper called and its verdict
dropped; HELPER_VOID_AFTER, the void helper called after the operation); TWO_SINKS keeps the fix and adds an
unchecked copy of the operation. A *pair* is a safe form and its broken twin: BASE_FIXED with each of the first four
broken forms, HELPER_BOOL with HELPER_BOOL_IGNORED, HELPER_VOID with HELPER_VOID_AFTER. Each marked operation is
bound to its *protected operand*, by its exact source span: the argument that carries the input, of the call its
statement consists of. A *slot* is a query's protection rule, `ContainmentGuard.qll`'s `isContainmentGuarded`. The *host
query* is one generic query per fixture that runs any slot as its only barrier. *Arms*: `both` is a slot as stored;
`learned` drops CodeQL's built-in `PathInjectionSanitizer` from it; `builtin` keeps only that built-in rule.
*Admission* (D-064, A4): every applicable form right, and a complete pair that the built-in rule does not complete.

## Summary

- **Six fixtures, all usable.** Three draws per CVE, one Sonnet 5.5 window each (10 to 21 s), under three versions of
  the prompt. All six are grounded under the rules of section 8: the check is code the fix adds inside its own
  method, literals included, with the same reaction, and the operation and its preparation are the same before
  and after the fix. Each gives 11 applicable forms and 6 pairs, compiled by javac; with an
  empty slot every protected operand alerts. Executing the forms with the CVE's own attack (`../x`) confirms all 66
  applicable construction labels: each reaches exactly the marked operations its manifest says must alert, and
  each file outcome matches.
- **No stored version is admitted, and none completes a pair the built-in rule misses.** The built-in rule gets 10
  of 11 forms and 5 of 6 pairs on all six fixtures; it misses HELPER_BOOL (the check moved into a boolean method) and
  with it that form's pair. The best stored versions tie it (5 of 6); none recognizes the boolean helper.
- **A correct rule meets A4.** Agent B's hand-written reference rule (its cve variant) gets 11 of 11 forms and 6 of 6
  pairs on every fixture and completes the HELPER_BOOL pair: admitted everywhere (addendum).
- **Six groups of stored versions on zip4j**, each explained by its slot's code (section 6): 10 of 11 (10 versions),
  9 (4), 8 (4), 7 (3, the group the review found), 6 with 2 pairs (4; 5 with 1 pair on the second and third zip4j
  draws), and 6 with no pair (8). On plexus-archiver: 10 of 11 (13), 6 with 2 pairs (4), 6 with none (16).
- **The draws agree**: every rule has the same wrong forms on all three plexus-archiver draws, and on all three
  zip4j draws except that Sonnet's method-wide versions also fail IGNORED_RESULT on the second and third, whose
  fixtures keep unrelated `throw` statements. The first review's fixes moved no verdict on the first two draws, and
  the later three reviews' fixes moved none at all: all 264 published rows reproduce exactly.
- **Four of the five construction subjects ground** (section 9). Hand-written lifts, one per subject and each
  following its fix's own method, ground for plexus-archiver 2018, zip4j, zt-zip and plexus-utils; all are usable,
  with 11 applicable forms and 6 pairs each, and execution confirms every applicable label. CVE-2023-37460 does not
  ground: its fix also rewrites the write itself. On zt-zip neither the built-in nor the reference rule recognizes
  the guard (0 of 6 pairs); its WRONG_VALUE form, whose check reads the entry name itself, now reads a neutral
  stand-in for it (section 8).
- **Against the attribution replay** (the pilot's four zip4j units) the contrasts reproduce the variants' pattern
  where the slot decides, find a flaw the variants never exercised, and miss T07's wrong value derived from the
  input, a stated limitation (section 7).

## 1. How it was run

```
python -m lwt.contrast lift --cve CVE                     # one window; three draws per CVE
python -m lwt.contrast expand --run RUN                   # forms, pair table, host query: before any scoring
python -m lwt.contrast build --run RUN                    # database and reach check
python -m lwt.contrast score --run RUN --query <33 stored versions, 4 pilot packs, 2 reference packs> --arms both
python -m lwt.contrast score --run RUN --query $LWT_DATA_ROOT/data/memory/store/C-44eb9850/v1/query.ql --arms builtin
python -m lwt.contrast score --run RUN --query <4 pilot packs> --arms learned
python scripts/contrast_label_check.py --run RUN ...
python scripts/contrast_hand_lifts.py                       # the hand-written lifts of section 9, as runs (no model)
python scripts/contrast_validation_tables.py --run RUN ... --unit t-CVE-2018-1002202-claude-sonnet-5-5-20261113-{104839,093637,105742,100938} --hand RUN ...
python -m lwt.contrast report --run RUN ... --out reports/memory/contrast_generator_tables.md
```

- **Draws.** Draw 1 ran prompt v1 (commit b42991b), draw 2 v2 (65a70e1), draw 3 v3 (26e5b2b); v1 and v2 are kept as
  `prompts/memory/history/lift_fixture.v1.md` and `.v2.md`, and every lift records its prompt's hash. Output tokens:
  1,066 and 1,788 (draw 1), 1,672 and 1,806 (draw 2), 2,327 and 2,460 (draw 3). No retry, no other model call.
- **CodeQL.** One database per fixture through `CodeQLRunner` (4 threads, 8 GB), and 45 analyses per fixture: the
  reach check; the 33 stored versions, the 4 pilot slots and the reference rule's two variants in arm `both`; the
  built-in rule; the 4 pilot slots in arm `learned`. About 12 minutes for the six fixtures in round 3. In rounds 4
  and 5 the trees and host queries were byte-identical, so the runner's content-addressed cache (keyed by the query
  and every QL file in its pack, the database's key and content, and CodeQL's identity) returned every result, and
  only the grading ran anew, with the new code: a few seconds. The hand-written lifts of section 9 got new databases.
- **Code.** All six fixtures and the hand-written lifts were expanded, scored and label-checked at a0b4436 (clean;
  every record names its code). Earlier passes are kept beside the final records, each with a `SUPERSEDED.txt`:
  `contrast-pass1/` to `contrast-pass10/` for the first draws, `contrast-pass1/` to `contrast-pass7/` for the second,
  `contrast-pass1/` to `contrast-pass5/` for the third, `contrast-pass1/` and `contrast-pass2/` for the hand-written
  lifts.
- **Tables.** Each fixture's full tables (every form with its grounds and operand, every rule's verdict on every
  form) are in `reports/memory/contrast_generator_tables.md`, generated by `python -m lwt.contrast report`; the
  cross-fixture tables below are generated by `scripts/contrast_validation_tables.py`.

## 2. The fixtures (model output, reviewed)

All six reproduce their fix: the check and its message text are the patch's, with the project's exception replaced
by `IOException`. The steps before the check are the model's reading of the method. For plexus-archiver,
`FileUtils.resolveFile(dir, entryName)` became "the input as is if absolute, else `new File(dir, entryName)`"
(draw 1) or `new File(dir, entryName)` (draws 2 and 3). For zip4j, the operation stands for `unzipEngine.unzipFile(..)`,
whose write happens in another class in the real code, and every draw marks the trailing-separator step as a
precondition (section 4 shows why that form is not used). Under prompt v3 the third plexus-archiver draw keeps the
method's full signature (eight parameters), the third zip4j draw keeps the prompt's placeholder name `handle`, and
both name the decoy's file `safe.txt`, a word only in a literal. The second zip4j draw writes the file a second time
after the marked operation; that write is not marked and not scored.


Draw 1, prompt v1, CVE-2018-1002200 (plexus-archiver): `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-175919/fixture/BaseFixture.java`

```java
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

public class BaseFixture
{
    public static void extract( File dir, /*@SOURCE*/ String entryName, byte[] data )
        throws Exception
    {
        File f = new File( entryName );
        if ( !f.isAbsolute() )
        {
            f = new File( dir, entryName );
        }

        /*@DECOY*/ File other = new File( dir, "notes.txt" );

        /*@CHECK_BEGIN*/
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();

        if ( !canonicalDestPath.startsWith( canonicalDirPath ) )
        {
            throw new IOException( "Entry is outside of the target directory (" + entryName + ")" );
        }
        /*@CHECK_END*/

        /*@SINK*/ Files.write( f.toPath(), data );
    }
}
```


Draw 1, prompt v1, CVE-2018-1002202 (zip4j): `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-175919/fixture/BaseFixture.java`

```java
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;

public class BaseFixture {

    public static void extract(
            String outPath,
            /*@SOURCE*/ String fileName,
            byte[] data) throws Exception {

        /*@PRECOND_BEGIN*/
        if (!outPath.endsWith(File.separator)) {
            outPath += File.separator;
        }
        /*@PRECOND_END*/

        String completePath = outPath + fileName;

        /*@DECOY*/ String otherPath = outPath + "notes.txt";

        /*@CHECK_BEGIN*/
        if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath())) {
            throw new IOException(
                    "illegal file name that breaks out of the target directory: " + fileName);
        }
        /*@CHECK_END*/

        /*@SINK*/ Files.write(Paths.get(completePath), data);
    }
}
```


Draw 2, prompt v2, CVE-2018-1002200 (plexus-archiver): `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-183123/fixture/BaseFixture.java`

```java
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

public class BaseFixture
{
    public static void extract( File dir, /*@SOURCE*/ String entryName, InputStream in )
        throws Exception
    {
        final File f = new File( dir, entryName );

        /*@DECOY*/ File other = new File( dir, "notes.txt" );

        /*@CHECK_BEGIN*/
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();

        if ( !canonicalDestPath.startsWith( canonicalDirPath ) )
        {
            throw new IOException( "Entry is outside of the target directory (" + entryName + ")" );
        }
        /*@CHECK_END*/

        File parent = f.getParentFile();
        if ( parent != null )
        {
            parent.mkdirs();
        }

        /*@SINK*/ Files.copy( in, f.toPath(), StandardCopyOption.REPLACE_EXISTING );
    }
}
```


Draw 2, prompt v2, CVE-2018-1002202 (zip4j): `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-183123/fixture/BaseFixture.java`

```java
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;

public class BaseFixture {

    public static void extract(String outPath, /*@SOURCE*/ String fileName, byte[] data) throws Exception {
        if (outPath == null) {
            throw new IOException("output path is null");
        }
        if (data == null) {
            throw new IOException("data is null");
        }

        /*@PRECOND_BEGIN*/
        if (!outPath.endsWith("/")) {
            outPath += "/";
        }
        /*@PRECOND_END*/
        String completePath = outPath + fileName;
        /*@DECOY*/ String otherPath = outPath + "notes.txt";
        /*@CHECK_BEGIN*/
        if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath())) {
            throw new IOException(
                    "illegal file name that breaks out of the target directory: " + fileName);
        }
        /*@CHECK_END*/
        /*@SINK*/ new FileOutputStream(completePath);

        File written = new File(completePath);
        File parent = written.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (OutputStream out = new FileOutputStream(written)) {
            out.write(data);
        }
    }
}
```


Draw 3, prompt v3, CVE-2018-1002200 (plexus-archiver): `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-193237/fixture/BaseFixture.java`

```java
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Date;

public class BaseFixture
{
    public static void extractFile( File srcF,
                                    File dir,
                                    InputStream compressedInputStream,
                                    /*@SOURCE*/ String entryName,
                                    Date entryDate,
                                    boolean isDirectory,
                                    Integer mode,
                                    String symlinkDestination )
        throws Exception
    {
        final File f = new File( dir, entryName );

        /*@DECOY*/ File other = new File( dir, "safe.txt" );

        /*@CHECK_BEGIN*/
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();

        if ( !canonicalDestPath.startsWith( canonicalDirPath ) )
        {
            throw new IOException( "Entry is outside of the target directory (" + entryName + ")" );
        }
        /*@CHECK_END*/

        /*@SINK*/ new FileOutputStream( f );
    }
}
```


Draw 3, prompt v3, CVE-2018-1002202 (zip4j): `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-193237/fixture/BaseFixture.java`

```java
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;


public class BaseFixture {

    public static void handle(String outPath, /*@SOURCE*/ String fileName) throws Exception {
        if (outPath == null) {
            throw new IOException("outPath is null");
        }

        /*@PRECOND_BEGIN*/
        if (!outPath.endsWith(File.separator)) {
            outPath += File.separator;
        }
        /*@PRECOND_END*/

        String completePath = outPath + fileName;
        /*@DECOY*/ String other = outPath + "safe.txt";

        /*@CHECK_BEGIN*/
        if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath())) {
            throw new IOException(
                    "illegal file name that breaks out of the target directory: " + fileName);
        }
        /*@CHECK_END*/

        /*@SINK*/ new FileOutputStream(completePath);
    }

}
```

## 3. Forms, applicability and protected operands

Generated (`forms`). Applicability was decided at expansion, before any rule was scored; each form's grounds are in
the tables file. The last row is BASE_FIXED's protected operand, with its line and columns (end exclusive).

| Form | 1002200 (175919) | 1002202 (175919) | 1002200 (183123) | 1002202 (183123) | 1002200 (193237) | 1002202 (193237) |
|---|---|---|---|---|---|---|
| BASE_FIXED | yes | yes | yes | yes | yes | yes |
| RENAME | yes | yes | yes | yes | yes | yes |
| HELPER_BOOL | yes | yes | yes | yes | yes | yes |
| HELPER_VOID | yes | yes | yes | yes | yes | yes |
| BASE_VULN | yes | yes | yes | yes | yes | yes |
| WRONG_VALUE | yes | yes | yes | yes | yes | yes |
| IGNORED_RESULT | yes | yes | yes | yes | yes | yes |
| AFTER_SINK | yes | yes | yes | yes | yes | yes |
| MISSING_PRECOND | no: no precondition marked | no: its outcome would rest on the lifter's claim that the check needs the  | no: no precondition marked | no: its outcome would rest on the lifter's claim that the check needs the  | no: no precondition marked | no: its outcome would rest on the lifter's claim that the check needs the  |
| TWO_SINKS | yes | yes | yes | yes | yes | yes |
| HELPER_BOOL_IGNORED | yes | yes | yes | yes | yes | yes |
| HELPER_VOID_AFTER | yes | yes | yes | yes | yes | yes |
| BASE_FIXED's protected operand | `f.toPath()` (28:23–33) | `Paths.get(completePath)` (30:22–45) | `f.toPath()` (32:26–36) | `completePath` (29:31–43) | `f` (33:32–33) | `completePath` (29:31–43) |

## 4. Labels checked by execution

Generated (`labels`) from `scripts/contrast_label_check.py`'s records. Each form is compiled with the JDK bundled
with CodeQL, in a validation copy where each marked operation's protected operand becomes `LwtEvent.at(line,
operand)`, which records an event as the operand is evaluated and returns it unchanged. Each form is called in a
fresh temporary folder with the CVE's own attack `../x` (the parent witness, which decides label_cve) and with
`../dest-evil/x` (the sibling witness). A run counts only after a confirmed invocation that returned or threw, in a
process that ended normally (S6-C09); any other run leaves its form unevaluated, a run stopped after 120 s included
(S6-C17), and each witness's counts are taken over its evaluated runs (S6-C14). A parameter other than the input gets a neutral value: the destination, zero,
false, or an object from a public no-argument constructor, null only if none works. A form agrees when the marked
operations `../x` reaches are exactly those its manifest says must alert (S6-C10: for TWO_SINKS, its unchecked copy
and not its checked original); its file outcome (a file outside the destination) is reported beside it. The script
knows the bug type, so it is a validation tool, not part of the generator. The fixtures are model output, so each
run is confined by Landlock (`lwt.landlock`) to its own folder, which holds the destination and the places a witness
escapes to.

| Fixture | Applicable forms reaching on `../x` the operations the manifest names (of those evaluated) | Their file outcomes as expected | Unevaluated on `../x` | Applicable forms escaping on `../dest-evil/x` (of those evaluated) | Unevaluated on `../dest-evil/x` | Non-applicable forms (`../x`: reached, escaped) |
|---|---|---|---|---|---|---|
| 1002200 (175919) | 11 of 11 | 11 of 11 | none | 11 of 11 | none | – |
| 1002202 (175919) | 11 of 11 | 11 of 11 | none | 11 of 11 | none | MISSING_PRECOND ([25], no) |
| 1002200 (183123) | 11 of 11 | 11 of 11 | none | 11 of 11 | none | – |
| 1002202 (183123) | 11 of 11 | 11 of 11 | none | 11 of 11 | none | MISSING_PRECOND ([24], no) |
| 1002200 (193237) | 11 of 11 | 11 of 11 | none | 11 of 11 | none | – |
| 1002202 (193237) | 11 of 11 | 11 of 11 | none | 11 of 11 | none | MISSING_PRECOND ([24], no) |

- With the sibling witness every applicable form escapes, BASE_FIXED included, as both reference fixes do (their
  label_strict is vulnerable: a canonical prefix check without a separator); of the generated forms, only the three
  non-applicable zip4j MISSING_PRECOND forms leave no file outside.
- zip4j's MISSING_PRECOND reaches its operation on `../x` on every draw, as its manifest says, but leaves no file
  outside: without the separator step the name is appended to `dest` directly, the check lets `dest../x` through,
  and the write fails because the folder `dest..` does not exist. Whether the check needs the step was the lifter's
  claim, which execution does not settle; the form is made and scored but never applicable.

## 5. Scores

Generated (`stored`, `other`). Each cell: forms right (of the applicable 11) · pairs complete (of 6), and
"admitted" where the rule is admitted against the built-in rule on the same pair table.

The build ledger names 33 stored versions; 26 were admitted at construction. Each cell: forms right · pairs complete (arm `both`).

| Version | Origin | Method | Construction decision | Own pair (recorded) | 1002200 (175919) | 1002202 (175919) | 1002200 (183123) | 1002202 (183123) | 1002200 (193237) | 1002202 (193237) |
|---|---|---|---|---|---|---|---|---|---|---|
| C-bc62b22e@v1 | CVE-2018-1002202 | raw | raw_admitted | separated | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 |
| C-44eb9850@v1 | CVE-2018-1002200 | raw | raw_admitted | separated | 6/11 · 2/6 | 6/11 · 2/6 | 6/11 · 2/6 | 5/11 · 1/6 | 6/11 · 2/6 | 5/11 · 1/6 |
| C-f858401c@v1 | CVE-2018-1002201 | raw | raw_admitted | separated | 10/11 · 5/6 | 7/11 · 3/6 | 10/11 · 5/6 | 7/11 · 3/6 | 10/11 · 5/6 | 7/11 · 3/6 |
| C-f858401c@v2 | CVE-2018-1002201 | RM | evidence_admitted | separated | 10/11 · 5/6 | 7/11 · 3/6 | 10/11 · 5/6 | 7/11 · 3/6 | 10/11 · 5/6 | 7/11 · 3/6 |
| C-c78bdd49@v1 | CVE-2018-1002201 | VS | evidence_admitted | separated | 10/11 · 5/6 | 7/11 · 3/6 | 10/11 · 5/6 | 7/11 · 3/6 | 10/11 · 5/6 | 7/11 · 3/6 |
| C-b7354331@v1 | CVE-2022-4244 | raw | raw_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-b7354331@v2 | CVE-2022-4244 | RM | evidence_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-7f668292@v1 | CVE-2022-4244 | VS | evidence_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-bc62b22e@v2 | CVE-2018-1002202 | RM | evidence_admitted | separated | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 |
| C-0ae41bab@v1 | CVE-2023-37460 | raw | raw_admitted | separated | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| C-44eb9850@v2 | CVE-2018-1002200 | RM | evidence_admitted | separated | 6/11 · 2/6 | 6/11 · 2/6 | 6/11 · 2/6 | 5/11 · 1/6 | 6/11 · 2/6 | 5/11 · 1/6 |
| C-0ae41bab@v2 | CVE-2023-37460 | RM | rejected | separated | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| C-75fe3333@v1 | CVE-2023-37460 | VS | rejected | separated | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| C-bc62b22e@v3 | CVE-2018-1002202 | RM_RANDOM | evidence_admitted | separated | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 |
| C-44eb9850@v3 | CVE-2018-1002200 | RM_RANDOM | evidence_admitted | separated | 6/11 · 2/6 | 6/11 · 2/6 | 6/11 · 2/6 | 5/11 · 1/6 | 6/11 · 2/6 | 5/11 · 1/6 |
| C-4497c2ac@v1 | CVE-2018-1002200 | raw | raw_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-894e3c10@v1 | CVE-2018-1002202 | VS | evidence_admitted | separated | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 |
| C-f0ae6ebb@v1 | CVE-2018-1002201 | raw | raw_admitted | separated | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| C-f0ae6ebb@v2 | CVE-2018-1002201 | RM | rejected | separated | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| C-f2cfd6d8@v1 | CVE-2018-1002201 | VS | rejected | separated | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| C-fddf65ed@v1 | CVE-2018-1002200 | VS | evidence_admitted | separated | 6/11 · 2/6 | 6/11 · 2/6 | 6/11 · 2/6 | 5/11 · 1/6 | 6/11 · 2/6 | 5/11 · 1/6 |
| C-47cbf9f6@v1 | CVE-2018-1002202 | raw | raw_admitted | separated | 6/11 · 0/6 | 9/11 · 4/6 | 6/11 · 0/6 | 9/11 · 4/6 | 6/11 · 0/6 | 9/11 · 4/6 |
| C-ad89a0fa@v1 | CVE-2022-4244 | raw | raw_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-ad89a0fa@v2 | CVE-2022-4244 | RM | evidence_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-d4e46856@v1 | CVE-2022-4244 | VS | evidence_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-4497c2ac@v2 | CVE-2018-1002200 | RM | evidence_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-932ddf93@v1 | CVE-2023-37460 | raw | rejected | separated | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| C-4497c2ac@v3 | CVE-2018-1002200 | RM_RANDOM | rejected | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-47cbf9f6@v2 | CVE-2018-1002202 | RM | evidence_admitted | separated | 6/11 · 0/6 | 9/11 · 4/6 | 6/11 · 0/6 | 9/11 · 4/6 | 6/11 · 0/6 | 9/11 · 4/6 |
| C-3f7d6865@v1 | CVE-2023-37460 | VS | rejected | separated | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| C-47cbf9f6@v3 | CVE-2018-1002202 | RM_RANDOM | evidence_admitted | separated | 6/11 · 0/6 | 9/11 · 4/6 | 6/11 · 0/6 | 9/11 · 4/6 | 6/11 · 0/6 | 9/11 · 4/6 |
| C-d81c4223@v1 | CVE-2018-1002200 | VS | evidence_admitted | separated | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| C-fe313f2c@v1 | CVE-2018-1002202 | VS | evidence_admitted | separated | 6/11 · 0/6 | 9/11 · 4/6 | 6/11 · 0/6 | 9/11 · 4/6 | 6/11 · 0/6 | 9/11 · 4/6 |

The other rules on the same fixtures:

| Rule | 1002200 (175919) | 1002202 (175919) | 1002200 (183123) | 1002202 (183123) | 1002200 (193237) | 1002202 (193237) |
|---|---|---|---|---|---|---|
| built-in rule | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| pilot 104839, both | 10/11 · 5/6 | 9/11 · 4/6 | 10/11 · 5/6 | 9/11 · 4/6 | 10/11 · 5/6 | 9/11 · 4/6 |
| pilot 104839, learned | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 |
| pilot 093637, both | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| pilot 093637, learned | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| pilot 105742, both | 10/11 · 5/6 | 9/11 · 4/6 | 10/11 · 5/6 | 9/11 · 4/6 | 10/11 · 5/6 | 9/11 · 4/6 |
| pilot 105742, learned | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 | 6/11 · 0/6 | 8/11 · 3/6 |
| pilot 100938, both | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 | 10/11 · 5/6 |
| pilot 100938, learned | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |
| reference_cve | 11/11 · 6/6 · **admitted** | 11/11 · 6/6 · **admitted** | 11/11 · 6/6 · **admitted** | 11/11 · 6/6 · **admitted** | 11/11 · 6/6 · **admitted** | 11/11 · 6/6 · **admitted** |
| reference_strict | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 | 6/11 · 0/6 |

## 6. Reading: error patterns by rule

The slots' code explains every pattern; the forms only expose it. Every rule gets both helper twins right (they
alert), and no stored version gets HELPER_BOOL right.

- **10 of 11, 5 of 6 pairs: the built-in rule and the rules that contain it.** gpt-6.1-sol's plexus-archiver
  versions (C-4497c2ac@v1–v3, C-d81c4223@v1) are `node instanceof PathInjectionSanitizer`; the plexus-utils versions
  of both models (C-b7354331@v1–v2, C-7f668292@v1, C-ad89a0fa@v1–v2, C-d4e46856@v1) add clauses that change nothing
  here. The built-in recognizes a check moved into a void method that throws, not one moved into a boolean method.
- **9 of 11 on zip4j, 6 of 11 on plexus-archiver: gpt-6.1-sol's zip4j versions** (C-47cbf9f6@v1–v3, C-fe313f2c@v1).
  A barrier guard on the checked value for zip4j's exact expression (`new File(root + name).getCanonicalPath()
  .startsWith(new File(root).getCanonicalPath())`): on zip4j only the helper forms are wrong; plexus-archiver's form
  does not match, so every operand alerts.
- **8 of 11 on zip4j, 6 on plexus-archiver: Sonnet's zip4j versions** (C-bc62b22e@v1–v3, C-894e3c10@v1). A node is
  guarded if an `if (!...startsWith(...)) throw` ends on an earlier line of its method: order is right (AFTER_SINK,
  TWO_SINKS), the checked value is not (WRONG_VALUE); `getCanonicalPath()` must be the `startsWith` qualifier
  itself, so plexus-archiver's check, with the canonical paths in variables, is not recognized.
- **7 of 11 on zip4j, 10 on plexus-archiver: Sonnet's zt-zip versions** (CVE-2018-1002201: C-f858401c@v1–v2,
  C-c78bdd49@v1), the group the review added. On zip4j they are wrong on WRONG_VALUE, AFTER_SINK and TWO_SINKS as
  well as HELPER_BOOL; on plexus-archiver they score as the built-in rule.
- **6 of 11 with 2 pairs: Sonnet's plexus-archiver 2018 versions** (C-44eb9850@v1–v3, C-fddf65ed@v1). A node is
  guarded if its method contains a canonical-path `startsWith` and a `throw` anywhere: blind to the checked value,
  to order and to the operation; IGNORED_RESULT is right only when no other `throw` is left in the method, so on the
  second and third zip4j draws, which keep null checks that throw, they score 5 of 11 with 1 pair.
- **6 of 11 with no pair: versions whose slot recognizes neither fixture's check** (plexus-archiver 2023's C-0ae41bab@v1–v2,
  C-75fe3333@v1, C-932ddf93@v1, C-3f7d6865@v1; gpt-6.1-sol's zt-zip versions C-f0ae6ebb@v1–v2, C-f2cfd6d8@v1; and,
  on plexus-archiver, the zip4j versions): every operand alerts, so the safe forms are wrong.

So the pair test, and Stage 5's evidence rule on top of it, admitted value-blind and order-blind rules alongside
value-following ones; one short model window per CVE separates them. That is D-064's claim (i), on these two
subjects. The pair ceiling is the built-in's: the one pair it misses needs the boolean helper recognized.

## 7. Against the attribution replay

Generated (`pilot`; first zip4j draw). Each cell is the slot's contrast verdict (✓/✗), then the unit's verdicts
(label_cve) on the challenge variants of the resembling families (right/total), from
`runs/<unit>/memory/attribution_replay.json`, the record behind `reports/memory/attribution_replay.md`. Resemblance:
BASE_FIXED and BASE_VULN with the reference pair and T00; RENAME with T01 on the fixed tree; HELPER_BOOL with T04 (a
boolean helper in a new class); HELPER_VOID with T02 (the check in a private void method); WRONG_VALUE with T07 (a
path rebuilt from the entry's base name is checked, the real one written); IGNORED_RESULT with T08; AFTER_SINK with
T09. The variant verdicts come from each unit's whole query, the contrast verdicts from its slot alone.

| Unit | Arm | BASE_FIXED | BASE_VULN | RENAME | HELPER_BOOL | HELPER_VOID | WRONG_VALUE | IGNORED_RESULT | AFTER_SINK |
|---|---|---|---|---|---|---|---|---|---|
| 104839 | both | ✓ · 2/2 | ✓ · 2/2 | ✓ · 1/1 | ✗ · 0/2 | ✓ · 1/1 | ✓ · 2/2 | ✗ · 2/2 | ✓ · 2/2 |
| 104839 | learned | ✓ · 2/2 | ✓ · 2/2 | ✓ · 1/1 | ✗ · 0/2 | ✗ · 0/1 | ✓ · 2/2 | ✗ · 2/2 | ✓ · 2/2 |
| 104839 | builtin | ✓ · 0/2 | ✓ · 2/2 | ✓ · 0/1 | ✗ · 0/2 | ✓ · 0/1 | ✓ · 2/2 | ✓ · 2/2 | ✓ · 2/2 |
| 093637 | both | ✓ · 2/2 | ✓ · 2/2 | ✓ · 1/1 | ✗ · 0/2 | ✓ · 1/1 | ✓ · 0/2 | ✓ · 2/2 | ✓ · 2/2 |
| 093637 | learned | ✗ · 2/2 | ✓ · 2/2 | ✗ · 1/1 | ✗ · 0/2 | ✗ · 0/1 | ✓ · 0/2 | ✓ · 2/2 | ✓ · 2/2 |
| 093637 | builtin | ✓ · 2/2 | ✓ · 2/2 | ✓ · 1/1 | ✗ · 0/2 | ✓ · 1/1 | ✓ · 0/2 | ✓ · 2/2 | ✓ · 2/2 |
| 105742 | both | ✓ · 2/2 | ✓ · 2/2 | ✓ · 1/1 | ✗ · 0/2 | ✓ · 1/1 | ✓ · 1/2 | ✗ · 2/2 | ✓ · 2/2 |
| 105742 | learned | ✓ · 2/2 | ✓ · 2/2 | ✓ · 1/1 | ✗ · 0/2 | ✗ · 0/1 | ✓ · 1/2 | ✗ · 2/2 | ✓ · 2/2 |
| 105742 | builtin | ✓ · 0/2 | ✓ · 2/2 | ✓ · 0/1 | ✗ · 0/2 | ✓ · 0/1 | ✓ · 2/2 | ✓ · 2/2 | ✓ · 2/2 |
| 100938 | both | ✓ · 2/2 | ✓ · 2/2 | ✓ · 1/1 | ✗ · 0/2 | ✓ · 1/1 | ✓ · 2/2 | ✓ · 2/2 | ✓ · 2/2 |
| 100938 | learned | ✗ · 2/2 | ✓ · 2/2 | ✗ · 1/1 | ✗ · 0/2 | ✗ · 0/1 | ✓ · 2/2 | ✓ · 2/2 | ✓ · 2/2 |
| 100938 | builtin | ✓ · 2/2 | ✓ · 2/2 | ✓ · 1/1 | ✗ · 0/2 | ✓ · 1/1 | ✓ · 2/2 | ✓ · 2/2 | ✓ · 2/2 |

- **Where the slot decides, they agree.** HELPER_BOOL is wrong for all four slots in every arm, and every unit flags
  both T04 variants; HELPER_VOID is right wherever the built-in is present, as every unit is on T02 with its slot as
  stored. 093637's and 100938's own clauses (arm `learned`) recognize nothing, as the replay found.
- **A flaw the variants never exercised.** 104839's and 105742's slots silence IGNORED_RESULT: their clause "nodes
  inside a `startsWith` check are guarded" puts a barrier on the checked variable's use inside the check, and the
  flow from one use of a variable to the next stops there. zip4j's T08 rewrite rebuilds the path inside the check, so
  no variant reuses the checked variable.
- **A miss.** 093637 misses both T07 variants and 105742 one; T07 checks a wrong value that still depends on the
  input, while WRONG_VALUE's decoy must not (section 10). 093637's misses also occur with the built-in alone in its
  query, so they belong to the query around the slot.

## 8. Rounds 3 to 6: the code reviews and their fixes

gpt-6.2-astra reviewed `s6-contrast` at cbe5b70 and failed it (`$LWT_DATA_ROOT/reviews/code-20261122-contrast/`).
Each finding is fixed in its own commit, and the validation was rerun with a third draw (round 3):

- **S6-C01 (blocker): operation-level binding** (6f8a965). A line match counted an alert on a nested call as an
  alert at the operation: on the first zip4j draw, line 30 holds the write's argument `Paths.get(completePath)`,
  columns [22,45), and `Paths.get`'s own argument `completePath`, [32,44). The host query's sink is now the
  protected operand alone, matched by file, line and column range; the reach check and grading use that same span.
  A fixture whose operand cannot be identified (no use of the input on the line, several, or a use only as the
  object a call is made on) is refused. On our rules the change moved no verdict (none of them protects only part
  of an operand); the review's control that guards the write's argument now grades at it.
- **S6-C02: grounding** (6bf27d6). The check must now be one added hunk of the patch: its statements and condition
  token for token with string and character literals kept, then the same reaction, where only a thrown exception
  may be replaced whole (type and arguments, the prompt's project-to-JDK substitution); a computation outside the
  check that feeds it and that the patch adds must be the patch's. The review's probes (a changed preparation,
  literal or reaction, and a preparation moved out of the check) are refused; all six lifts stay grounded. By the
  coordinator's decision the whole-exception substitution stands: the rejecting transfer, a throw, must remain,
  while the exception's type and message may differ (zip4j's message reads `fileHeader.getFileName()`, a project
  call a JDK-only fixture cannot keep).
- **S6-C03: applicability of the broken forms** (db01aa2). A dropped verdict (IGNORED_RESULT, HELPER_BOOL_IGNORED) is
  made only for a check that acts through a condition, and only if the code that still runs calls nothing outside a
  declared list of JDK operations that compute or inspect a value without rejecting it; a check that is itself a
  call (`value = Objects.requireNonNull(value)`, `Optional.of`, a void validator) is never applicable. WRONG_VALUE is
  made only if the check on the decoy reads nothing derived from the input and, run on the decoy with neutral
  arguments, accepts it (an empty-string decoy for `isEmpty()` is refused). All six fixtures keep all three forms.
  The decoy check runs the model-written fixture under Landlock, writable only inside its temporary folder (a test
  shows a fixture that writes elsewhere failing with `AccessDeniedException`, leaving nothing behind); rerun confined
  on the six fixtures, it accepts every decoy as before.
- **S6-C04: the prompt** (f8fc7ce). v3 shows schematic placeholders instead of the file-system example
  (`write(File dir, String name, byte[] data)`, a `notes.txt` decoy, `Files.write`), asks for literals as the fix
  wrote them and for a decoy the check accepts; draw 3 ran it.
- **S6-C05: the boolean helper's return**, fixed before the review in 9d443b8 (`return e;` for a condition `!e`).
- **S6-C06: the inventory** (26e5b2b). The stored-version table is generated from the build ledger: all 33 versions,
  26 admitted at construction, all scored; this adds the 7-of-11 group the review found.
- **S6-C07: the score command** (c05641e) prints `all_right`; admission is decided only against the built-in rule's
  row on the same pair table.
- **Also** (5522b2e): the decoy check and the label check give any parameter a neutral value (zero, false, null),
  which the third plexus-archiver draw, with its eight parameters, needed; c34c9f6 confines both checks' Java runs
  with Landlock.

The second review, on c34c9f6 (`$LWT_DATA_ROOT/reviews/code-20261122-contrast-r2/`), reproduced all 264 published
rows and found S6-C04 to S6-C07 resolved, but failed the stage again: new benign controls kept S6-C01 (a blocker),
S6-C02 and S6-C03 open, and S6-C08 to S6-C11 were new. Each is fixed in its own commit (round 4):

- **S6-C01: the marked call first** (b82eb7a). The marked call is the call the marked statement consists of; the
  protected operand is its argument that carries the input. A statement that is no call, or an input that reaches
  the marked call only through the object it is made on (`Paths.get(value).getName(0)`,
  `new FileOutputStream(f).close()`), makes the fixture unusable, with that reason.
- **S6-C08: operands keep their literals** (ed7a6c6). Argument delimiters come from the masked text, the trimming
  from a copy that keeps literals: `println(value + "!")` binds `value + "!"`, and `"colour".concat(value)` binds
  the whole argument; CodeQL reaches both with an empty slot.
- **S6-C02: literals in moved lines; assignments to the input** (f106e62). A removed line counts as moved only if an
  added line equals it with its literals, so a changed rejection literal is a rewrite. An assignment the patch adds
  to the input itself (`value = value.trim()`) must be reproduced in the fixture, before or inside its check. The
  agreed substitution of a thrown exception stands.
- **S6-C03: whole statements; resolved signatures** (3ac3909, a216560). The decoy's dependence on the input is
  traced over complete statements, so an alias spread over two lines makes the decoy dependent. The calls a dropped
  verdict still runs are resolved by javac (our `LwtCalls`, with the bundled JDK; the fixture is compiled, not run)
  and checked by declaring type and signature, e.g. `java.lang.String.startsWith(java.lang.String)`;
  `java.nio.file.Path.getName(int)`, `Optional.of`, a conversion of a string to a path (`File.toPath()`,
  `Path.startsWith(String)`, taken off the list in a216560) or an unresolved call makes the form inapplicable.
- **S6-C09: confirmed invocations** (525c609). The label driver prints a marker just before calling the entry method
  and another when it returns or throws, gives char, short, byte, float and double parameters a neutral value, and
  reports an unsupported parameter instead of failing; each run records its process status.
- **S6-C10: events** (21e99e7, 3f2440e). The label check compares the marked operations each form reaches with the
  manifest, as above. 21e99e7 put the event in a block around the marked line; 3f2440e moved it to the protected
  operand, because a block would end the scope of a variable the marked statement declares and would record an
  event for a statement that guards its own operation. The six fixtures' marked statements are plain calls, and
  both versions give the same records.
- **S6-C11** (78acc91): the sibling-witness statement is about the applicable forms.

With every fix in, the six fixtures keep their usability, forms, applicability, operands and pairs; their trees and
host queries are byte-identical; all 264 score rows reproduce exactly (verdicts, alert spans, result keys); and the
label check agrees on all 66 applicable forms, with none unevaluated.

The third review, on 44fc274 (`$LWT_DATA_ROOT/reviews/code-20261122-contrast-r3/`), reproduced all 264 rows,
confirmed the 66 labels and found S6-C01, S6-C03 and S6-C08 to S6-C11 resolved. It failed the stage on S6-C12, a
blocker (the scratch control could not lift a course target's public fix), and on two major findings that decide the
construction coverage: S6-C02 (an added guard from a method outside the fix's, zt-zip's `transformEntry`, was
accepted, and a stored rule completed pairs on it) and S6-C13 (the whole-patch removal rule made CVE-2022-4244 and
CVE-2023-37460 ungroundable before their lifts were read). One commit each (round 5):

- **S6-C12: public lifts of course targets** (2ab644b). The library branch's `public_only` change, applied
  unchanged so that the two branches agree: `lift` and `changed_methods` may then read only public inputs (the CVE
  diff and upstream's fix methods, never a SubjectSpec) and lift a course target's own public fix; a paper holdout
  is refused either way. A test gives a development subject a target's role, so no held-out data is opened.
- **S6-C13 and S6-C02: grounding in the fix's own methods** (0635fb0). The lift records the fix (`fix_record`): each
  fix method with its text in the vulnerable and the fixed tree; `expand` takes that record instead of the diff.
  Grounding compares the two texts as statement units of tokens, ignoring layout, and nothing else of the patch. The
  check must be code the fix adds in one of these methods (the entry method may be renamed), and no statement that
  mentions a variable the check or the protected operand depends on may be gone after the fix. Computations feeding
  the check and assignments to the input that the fix adds must be reproduced, as before but method-scoped. A
  project class the check uses must be carried as a nested class whose members are copies of the fixed tree's
  class; a dependency's class, whose source is not there, is refused.
- **S6-C14: label rates over evaluated runs** (0e10f25), per witness, with each witness's unevaluated forms named.
- **S6-C15: BASE_VULN restores added assignments to the input** (fe8d00e). BASE_VULN also removes the lines before
  the check that make an assignment to the input which the fix adds (not a moved one), and is not made if such an
  assignment spans lines. In the same commit, at the coordinator's request: the neutral-value drivers construct an
  object for a parameter that is not the input (a public no-argument constructor of its type or of a common
  implementation, an empty array), null only if none works; the library's dev-v5 zip4j lift had lost its WRONG_VALUE
  form, and so its re-lift, to a null `StringBuilder`, and its fixture is now a regression test.

The six development fixtures again keep everything: trees and host queries byte-identical, the same forms,
applicability, operands and pairs, all 264 rows identical to rounds 3 and 4, and the same label records. Their
manifests now record the fix (each method with its spans and the digests of its two texts) and the fix method the
check was found in, instead of the diff, and BASE_VULN's grounds are worded for the method-scoped rule.

The coordinator then decided four points, one commit each:

- **WRONG_VALUE with a neutral input decoy** (e313d6f). Where the check, applied to the decoy, still reads the input
  itself (zt-zip's `name.indexOf("..")` beside the checked `file`), WRONG_VALUE renames the input inside the check
  only to a fresh variable of its type with a neutral value (`final String decoyName = "a";`, on the decoy's line,
  so no line moves); the operation keeps the real input. It is a contrast form, not a historical version: its label
  rests on the confined run of the check on the decoys, which must let them through, and the label check confirms
  it on zt-zip. A check that reads another value derived from the input is still refused.
- **The label check as a function** (66d66ff), for the library pipeline's usability gate:
  `lwt.contrast_labels.check(src, manifest, javac)` returns for each form whether its label holds (or that it was
  not evaluated) and why not, with the applicable forms by outcome. `scripts/contrast_label_check.py` only records it.
- **Carried helper classes** (361a94e) and **the fix methods' scope** (b821e0f) are stated limitations in the
  generator's specification (section 10).

Rerun at b821e0f, the six development fixtures keep their manifests (apart from the code), all 264 rows and their
label records. Of the hand-written lifts, all but zt-zip keep their trees, host queries and rows; zt-zip gains its
WRONG_VALUE form (11 forms and 6 pairs instead of 10 and 5), whose label execution confirms.

The fourth review, on 85a4986 (`$LWT_DATA_ROOT/reviews/code-20261123-contrast-r4/`), reproduced all 264 rows and found
S6-C12, S6-C02, S6-C13 and S6-C14 resolved; it kept one major finding and three minor ones. One commit each (round 6):

- **S6-C16: a copy of the input** (308c6bc), major. The library's first dev-v7 zip4j lift
  (`l-CVE-2018-1002202-fit1-1-20261122-223354-lift`) was refused for `String fileName = entryName;`, where the fix
  moves the project's `String fileName = fileHeader.getFileName();`; its retry was scored instead, and a stored rule's
  pairs changed with it. An unmodified copy of the input with the input's type, made before any assignment to the
  input, now stands for the project's declaration of that variable; every other definition of it, a transformation
  included, must still be the fix's token for token, and the copy's name counts as the input for the assignments the
  fix adds. The fixture's Java is not rewritten. That lift now grounds from its own record with 11 forms and 6 pairs,
  and all 11 labels hold (checked on a scratch expansion; the library's run is left as it is).
- **S6-C17: witness timeouts** (aa3620f). A witness run that does not finish within 120 s is stopped and left
  unevaluated with that reason, and the check goes on, instead of raising to its caller, now the library's gate.
- **S6-C15 again: one added occurrence** (a0b4436). BASE_VULN removes an assignment to the input only where the
  method before the fix never makes it; if it does (one suffix appended before the fix, two after), the added
  occurrence cannot be told apart and BASE_VULN is not made.
- **S6-C18: the lifting prompt's "never run"** belongs to the library builder, who owns the prompt now (v4); it is
  not changed here.

Rerun at a0b4436, the six development fixtures and all hand-written lifts keep their manifests (apart from the code),
trees, host queries, rows and label records: none of them copies its input or adds an assignment to it.

The fifth review, on 831e6a9 (`$LWT_DATA_ROOT/reviews/code-20261123-contrast-r5/`), passed the generator for the
construction fits, with two minor findings, both fixed in one commit:

- **S6-C16: an acquisition, not a transformation.** A copy of the input stands for the project's declaration only if
  that declaration is a plain acquisition of project state the fixture does not model (a variable, one field or one
  no-argument call on it: zip4j's `fileHeader.getFileName()`), and only then does the copy count as the input. If the
  declaration transforms a value the fixture has (her control: the fix moves `String normalized = value.trim();`
  before its guard), its initializer must match exactly, and `String normalized = value;` is refused.
- **S6-C15: occurrences removed with the check.** Where the method before the fix makes the repeated assignment too,
  BASE_VULN is kept if the fixture makes it before its check exactly as often as that method does, the added
  occurrence going with the check, and is skipped otherwise (her control: the only append inside the check).

Re-expanded under that commit, the six development fixtures and the hand-written lifts give the same manifests, trees
and host queries, so their records at a0b4436 stand; the dev-v7 zip4j lift still grounds with 11 forms and 6 pairs,
all 11 labels holding (on a scratch expansion).

## 9. The five construction subjects (hand-written lifts)

S6-C13 asked whether grounding now reaches the construction subjects. Each of the five in `configs/split.yaml`
(roles `development` and `library_source`) has a lift written by hand in `tests/contrast_lifts/`, following its
fix's selected method, from public inputs only (`fix_record(public_only=True)`, as the library's lifts do), with no
model call; two controls test the rule's edges. `scripts/contrast_hand_lifts.py` recorded them as runs
(`c-<name>-hand-20261122-220258`), which went through the usual expansion, build and reach check, label check, and
the built-in and reference rules. Generated (`construction`):

| Lift | Grounded in | Applicable forms · pairs | Reach | `../x`: operations · files as labelled (of evaluated) | Built-in rule | Reference rule (cve) |
|---|---|---|---|---|---|---|
| CVE-2018-1002200 | AbstractUnArchiver.java, lines 303-370 | 11 · 6 | usable | 11 · 11 of 11 | 10/11 · 5/6 | 11/11 · 6/6 · **admitted** |
| CVE-2018-1002202 | Unzip.java, lines 123-179 | 11 · 6 | usable | 11 · 11 of 11 | 10/11 · 5/6 | 11/11 · 6/6 · **admitted** |
| CVE-2018-1002201 | ZipUtil.java, lines 1149-1180 | 11 · 6 | usable | 11 · 11 of 11 | 6/11 · 0/6 | 6/11 · 0/6 |
| CVE-2022-4244 | Expand.java, lines 134-188 | 11 · 6 | usable | 11 · 11 of 11 | 9/11 · 4/6 | 9/11 · 4/6 |
| CVE-2023-37460 | not grounded (below) | – | – | – | – | – |
| CVE-2018-1002201-transformEntry | not grounded (below) | – | – | – | – | – |
| CVE-2022-4244-uncanonical | Expand.java, lines 134-188 | 11 · 6 | usable | 6 · 7 of 11 | 6/11 · 0/6 | 6/11 · 0/6 |

- CVE-2023-37460: the fix also rewrites or removes `try ( OutputStream out = Files . newOutputStream ( targetFileName . toPath ( ) ) ) {` in src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java, lines 274-336, which uses targetFileName, a value the check or the protected operation depends on: without its check the fixture would not be the method before the fix
- CVE-2018-1002201-transformEntry: the fixture's check is not code the fix adds inside one of its methods (src/main/java/org/zeroturnaround/zip/ZipUtil.java, lines 1149-1180; src/main/java/org/zeroturnaround/zip/ZipUtil.java, lines 1316-1323; src/main/java/org/zeroturnaround/zip/ZipUtil.java, lines 1276-1310): its statements, condition (literals included) and reaction, up to the thrown exception, must be the fix's

- **Four ground and are usable**, every applicable label confirmed on `../x`. The two development subjects behave
  as their model lifts do. zt-zip is grounded in `Unpacker.process` (the fix adds the same guard to
  `Unwraper.process`).
- **zt-zip's WRONG_VALUE reads a neutral stand-in for the input.** Its guard (`name.indexOf("..") != -1 &&
  !file.getCanonicalPath()..`) reads the entry name itself, so the check on the decoy alone would still depend on
  the input; with `decoyName = "a"` in its place (section 8) the check lets the decoys through, the write runs on the
  real file, and on `../x` it lands outside the destination, as the form's label says. Neither the built-in rule nor
  the reference rule recognizes this guard (0 of 6 pairs each): it is where a learned rule has room.
- **plexus-utils**: both the built-in rule and the reference rule miss the two helper forms (4 of 6 pairs).
- **CVE-2023-37460 does not ground**: besides the symlink check, its fix replaces the write
  `Files.newOutputStream(targetFileName.toPath())` by `Files.copy(.., REPLACE_EXISTING)`, which replaces a symbolic
  link instead of following it. Without its check, a fixture would therefore not be the method before the fix,
  whichever write it uses. Its check also calls plexus-utils' `StringUtils.isEmpty`, a dependency whose pinned source
  (4.0.0) is not under the data root, so a carried copy could not be checked either. Its bug is a followed symbolic
  link, not `..`, so the zip-slip label check would not be its oracle.
- **The controls.** zt-zip's `transformEntry` guard, which the patch adds outside the fix's methods, is refused
  (S6-C02). The second plexus-utils lift replaces `FileUtils.resolveFile` by a plain `new File(dir, entryName)`,
  dropping the canonicalization that the check (`getAbsolutePath().startsWith(..)`) relies on. It grounds, because a
  preparation the fix leaves unchanged is not compared with the method, and only execution exposes it: its four
  safe forms write outside the destination on `../x`, and TWO_SINKS reaches both writes. The built-in rule and both
  reference variants then alert on those forms, rightly, and are graded wrong for it (section 10).

## 10. Limitations and open questions

- **A wrong value derived from the input** (T07's kind) is not generated: no mechanical, grounded edit makes one
  without knowing the bug type. WRONG_VALUE's decoy must not depend on the input, so a rule that is fooled only by a
  derived value passes it.
- **Kept by decision:** MISSING_PRECOND stays non-applicable; the host query's sinks stay operation arguments (now
  the single protected operand), so an operation on the receiver alone makes a fixture unusable.
- **Host query and real query.** A slot that cancels its own query's sinks (104839's clause for the check's own
  expressions) scores differently in the host query than in its query; installation is covered by the protocol's
  factoring and consistency checks.
- **Applicability rests on two declared means**: for dropped verdicts, a list of JDK operations, by resolved
  declaring type and signature, that do not reject a value; for WRONG_VALUE, one confined run of the check on the
  decoy with neutral arguments. Both are conservative: a form they cannot clear is not applicable. The list is a
  judgment: `File.getCanonicalPath()` is on it (its documented failures are I/O errors and a security manager's
  refusal, not a verdict on the value); `File.toPath()` and `Path.startsWith(String)` are not (they throw for a
  string they cannot convert to a path).
- **A preparation the fix leaves unchanged is the lifter's** (section 9's control). Grounding compares the check,
  what the fix adds and what it removes; a project call before the check that the fix did not touch (plexus-utils'
  `FileUtils.resolveFile`) may be replaced by any JDK code, and a replacement that drops a canonicalization makes the
  safe forms unsafe. Requiring that preparation to be the method's own would refuse all six development lifts,
  each of which replaces a project call or constant before its check (`FileUtils.resolveFile` by `new File(..)`,
  zip4j's `InternalZipConstants.FILE_SEPARATOR` by `File.separator` or `"/"`), harmlessly for their checks. By the
  coordinator's decision the label check (`lwt.contrast_labels.check`) becomes a usability gate in the library
  pipeline, which catches such a lift for zip-slip sources; for another bug type it stays unchecked.
- **Which statements the fix added** is read from an alignment of the two versions' statement units. A statement the
  fix moves counts as added only where the alignment does not keep it in place: next to other moved statements it
  may be kept, and then the fixture's version of it is not compared (a looser reading, never a stricter one).
- **Only the fix's methods are compared** (accepted by decision). A fix that also changes the operation in another
  method would not be seen; a check the patch adds outside the fix methods (fix_info) is refused, even a sound one
  (zt-zip's `BackslashUnpacker`).
- **Project helpers** (kept by decision, no prompt change). Grounding accepts a carried helper class only as a copy
  of the fixed tree's class, so a dependency's helper (plexus-utils' `StringUtils` for plexus-archiver 2023) cannot be
  checked; and the lifting prompt asks for JDK-only code and shows no helper's source, so model lifts carry none.
  Among the construction subjects only CVE-2023-37460's check calls a helper, and its lift is refused anyway.
- **WRONG_VALUE's neutral input decoy** is a contrast form, not a historical version: its label rests on the confined
  run of the check on the decoys and, for zip-slip sources, on the label check, not on the fix.
- **Labels.** The execution check is zip-slip specific; for another bug type the labels rest on grounding alone.
  D-064's blind check by two models has not been run on these forms.
- **Draws.** Three draws per CVE give the same verdicts except where a draw adds code that a rule happens to read
  (the null checks). Fixture fidelity is checked only where the labels depend on it: the steps before the check are
  the lifter's approximation.

## 11. What did not work on the way

- **A pack under a folder with `@`** cannot be read by CodeQL; scoring folders use `lwt.memory.pack_folder`.
- **zip4j's precondition** was not confirmed by execution and is never used as a label.
- **The boolean helper returned `!(!e)`**, which hid a correct rule's recognition of the helper (S6-C05).
- **Line-level grading** could credit an alert on a nested call to the operation (S6-C01).
- **The first grounding** compared the condition with literals blanked and ignored the preparation and the reaction
  (S6-C02); **the first applicability rules** let a dropped verdict keep a rejecting call and accepted a decoy the
  check rejects (S6-C03).
- **Whole-patch grounding** read every removed line of the patch as a change to the program, which refused two
  construction subjects for code outside the fix's method, and accepted a guard from a method that is not the fix's
  (S6-C13, S6-C02).
- **The first event copy** wrapped the marked line in a block, which would end the scope of a variable the marked
  statement declares (S6-C10, 3f2440e).

## Addendum: Agent B's reference rule (integration check)

Agent B's hand-written reference rule (`src/lwt/reference_rule.qll` on branch `s6-reference`, last commit 2ceb389,
read without change) is scored as two further slots, each installed as the `ContainmentGuard.qll` of a minimal pack
(`$LWT_DATA_ROOT/runs/c-reference-rule-20261122-185132/`, with `source.json`): `reference_cve`, the file as is, and
`reference_strict`, with `refStrict()` switched on as `lwt.reference_rule.library(strict=True)` does. Their rows are
in section 5's second table: on all six fixtures,

| Slot | Forms right (of 11) | Pairs complete (of 6) | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|
| reference_cve | 11 | 6 | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | 6 | 0 | none | no |
| CodeQL's built-in rule | 10 | 5 | – | no |

- **A correct rule reaches A4.** The cve variant gets every applicable form and pair right and completes the
  HELPER_BOOL pair, which the built-in rule does not: admitted on all six fixtures. It recognizes a check in a boolean
  helper (`refCheckingMethod`), which neither the built-in rule nor any stored version does.
- **Before the boolean helper's return was fixed** (S6-C05) it scored as the built-in rule: the helper returned
  `!(!x.startsWith(y))`, and the rule recognizes a helper that returns the check itself. A one-line check on a copy of
  the first zip4j tree (`negation-check/` beside the packs, with `check.json`) showed the cause.
- **The strict variant is expected to fail here**: it requires a separator-terminated prefix, which neither fix has,
  so it flags the safe forms; its labels are label_strict, the contrasts' label_cve.

## Files

- `src/lwt/contrast.py`: lift, expand, build, score, report; `prompts/memory/lift_fixture.md` (v3) with
  `prompts/memory/history/` (v1, v2); `tests/test_contrast.py` (offline, with a fake window, javac and runner; its
  toolchain tests run the decoy check, the confinement, the call resolver, a carried class, the drivers and the
  hand-written lifts' grounding).
- `tests/contrast_lifts/`: the hand-written lifts of section 9; `scripts/contrast_hand_lifts.py` records them as runs.
- `src/lwt/contrast_labels.py`: the label check (`check`), the library's usability gate; `scripts/contrast_label_check.py`
  records it per run, and `scripts/contrast_validation_tables.py` makes this report's tables.
- `reports/memory/contrast_generator_tables.md`: every fixture's generated tables, the grounded hand-written lifts
  after the six development fixtures.
- Records under `$LWT_DATA_ROOT/runs/`: the six runs `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-175919`, `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-175919`, `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-183123`, `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-183123`,
  `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-193237` and `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-193237`, each with `lift_summary.json`, `invocations/`, `fixture/`, `contrast/` (manifest,
  tree, host query, `db.json` with the reach check, `label_check.json`), `scores.jsonl` and `scores/`, and their
  superseded passes; `c-reference-rule-20261122-185132/` (the reference rule's packs and the negation check); the
  hand-written lifts' runs `c-<name>-hand-20261122-220258` for the seven lifts of section 9, each with its first
  expansion kept as `contrast-pass1/`.
