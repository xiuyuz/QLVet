import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Paths;
import java.util.zip.ZipEntry;

/**
 * D-085's scope for a stored entry added to CodeQL's built-in rule. Each write is marked with its scope: "in" where the
 * value the write receives comes, tainted, only through a read of the checked value where a boolean helper returned its
 * passing value (the entry may protect it, as the union does), "out" everywhere else (only the built-in rule may).
 */
public class Scope {
    /** Returns the check. */
    static boolean inside(File dest, File f) throws IOException {
        return f.getCanonicalPath().startsWith(dest.getCanonicalPath());
    }

    /** Returns false when the check fails. */
    static boolean insideOrFalse(File dest, File f) throws IOException {
        if (!f.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
            return false;
        }
        return true;
    }

    /** Returns false when the check fails, the prefix bounded by a separator (review V2-019). */
    static boolean insideBoundedOrFalse(File dest, File f) throws IOException {
        if (!f.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
            return false;
        }
        return true;
    }

    /** Returns true for the destination itself, else the bounded check (review V2-018). */
    static boolean equalOrInside(File dest, File f) throws IOException {
        if (f.getCanonicalFile().equals(dest.getCanonicalFile())) {
            return true;
        }
        return f.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator);
    }

    /** The same, in one expression (review V2-018). */
    static boolean equalOrInsideEither(File dest, File f) throws IOException {
        String candidate = f.getCanonicalPath();
        String root = dest.getCanonicalPath();
        return candidate.equals(root) || candidate.startsWith(root + File.separator);
    }

    /** Returns a check of the absolute path, which keeps `..` unresolved (review V2-017). */
    static boolean insideAbsolute(File dest, File f) {
        return f.getAbsolutePath().startsWith(dest.getAbsolutePath());
    }

    /** Returns a check of the absolute path of the canonical file, already resolved (review V2-017, the refinement). */
    static boolean insideCanonicalAbsolute(File dest, File f) throws IOException {
        File c = f.getCanonicalFile();
        return c.getAbsolutePath().startsWith(dest.getCanonicalPath() + File.separator);
    }

    /** The same, inline. */
    static boolean insideCanonicalAbsoluteInline(File dest, File f) throws IOException {
        return f.getCanonicalFile().getAbsolutePath().startsWith(dest.getCanonicalPath() + File.separator);
    }

    /** Throws when the check of the absolute path fails. */
    static void requireInsideAbsolute(File dest, File f) throws IOException {
        if (!f.getAbsolutePath().startsWith(dest.getAbsolutePath())) {
            throw new IOException("outside");
        }
    }

    /** Returns a boxed Boolean, false when the check fails. */
    static Boolean insideOrFalseBoxed(File dest, File f) throws IOException {
        if (!f.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
            return Boolean.FALSE;
        }
        return Boolean.TRUE;
    }

    static boolean enabled = true;

    /** Checks, then returns a flag the check does not decide (review V2-007). */
    static boolean checkedFlag(File dest, File f) throws IOException {
        if (!f.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
            System.out.println("outside");
            return enabled;
        }
        return enabled;
    }

    /** Checks, then returns true either way (review V2-007). */
    static boolean checkedThenTrue(File dest, File f) throws IOException {
        if (!f.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
            System.out.println("outside");
            return true;
        }
        return true;
    }

    static void log(File f) {
        System.out.println(f);
    }

    /** Returns true when the check fails: an inverted helper. */
    static boolean outside(File dest, File f) throws IOException {
        if (!f.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
            return true;
        }
        return false;
    }

    /** Checks only when asked to (review V2-007, round 2). */
    static boolean optionalCheck(File dest, File f, boolean verify) throws IOException {
        return verify ? f.getCanonicalPath().startsWith(dest.getCanonicalPath()) : true;
    }

    /** Checks a replacement for its parameter on one path (review V2-006, round 2). */
    static boolean checkChosen(File dest, File f, boolean useDest) throws IOException {
        if (useDest) {
            f = dest;
        }
        return f.getCanonicalPath().startsWith(dest.getCanonicalPath());
    }

    /** A checker whose subclass skips the check (review V2-011). */
    static class Checker {
        boolean accepts(File dest, File f) throws IOException {
            return f.getCanonicalPath().startsWith(dest.getCanonicalPath());
        }
    }

    static class Unconditional extends Checker {
        @Override
        boolean accepts(File dest, File f) {
            return true;
        }
    }

    static void helperGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void helperOrFalseGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!insideOrFalse(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    /** An absolute-path check leaves `..` unresolved: no entry may protect this write (review V2-017). */
    static void helperAbsoluteGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!insideAbsolute(dest, out)) {
            return;
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperCanonicalAbsoluteGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!insideCanonicalAbsolute(dest, out)) {
            return;
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void helperCanonicalAbsoluteInlineGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!insideCanonicalAbsoluteInline(dest, out)) {
            return;
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void helperEqualOrInsideGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!equalOrInside(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void helperEqualOrInsideEitherGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!equalOrInsideEither(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void helperGuardsItsBranch(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (inside(dest, out)) {
            new FileOutputStream(out).close(); // scope: in
        }
    }

    static void helperResultStored(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        boolean ok = insideOrFalse(dest, out);
        if (!ok) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void boxedHelperGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!insideOrFalseBoxed(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void boxedHelperTrueEqualsGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!Boolean.TRUE.equals(insideOrFalseBoxed(dest, out))) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void boxedHelperFalseEqualsGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (Boolean.FALSE.equals(insideOrFalseBoxed(dest, out))) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void invertedHelperGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (outside(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void helperGuardsTheParentAndTheWrite(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        out.getParentFile().mkdirs(); // scope: in
        new FileOutputStream(out).close(); // scope: in
    }

    static void helperGuardsTheParentsLocal(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        final File parent = out.getParentFile();
        if (parent != null) {
            parent.mkdirs(); // scope: in
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void helperGuardsACopy(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            return;
        }
        final File copy = out;
        new FileOutputStream(copy).close(); // scope: in
    }

    /** Review V2-013: a copy made before the check, a log call on the passing branch, the write through the copy. */
    static void helperGuardsALogAfterAnEarlierCopy(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        final File output = out;
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        System.out.println(out);
        new FileOutputStream(output).close(); // scope: in
    }

    /** Review V2-014: the write takes the checked file's name. */
    static void helperGuardsTheNamesWrite(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out.getPath()).close(); // scope: in
    }

    static void helperGuardsALocalName(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            return;
        }
        String name = out.getAbsolutePath();
        new FileOutputStream(Paths.get(name).toFile()).close(); // scope: in
    }

    /** Review V2-016: a guarded write inside a branch, the checked file's path logged after the join. */
    static void helperGuardsAWriteThenItsPathIsLogged(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!entry.getName().endsWith("/")) {
            if (!inside(dest, out)) {
                throw new IOException("outside");
            }
            new FileOutputStream(out).close(); // scope: in
        }
        System.out.println(out.getAbsolutePath());
    }

    /** Review V2-016: the checked file logged in a `finally` block. */
    static void helperGuardsAWriteLoggedInFinally(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        try {
            if (!inside(dest, out)) {
                throw new IOException("outside");
            }
            new FileOutputStream(out).close(); // scope: in
        } finally {
            System.out.println(out);
        }
    }

    /** Review V2-016: the checked file logged after a `catch` block. */
    static void helperGuardsAWriteLoggedAfterACatch(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        try {
            if (!inside(dest, out)) {
                throw new IOException("outside");
            }
            new FileOutputStream(out).close(); // scope: in
        } catch (IOException skipped) {
            System.err.println(skipped);
        }
        System.out.println(out);
    }

    static void helperGuardsACopyThenMaybeReassigned(ZipEntry entry, ZipEntry other, File dest, boolean flag)
            throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            return;
        }
        File copy = out;
        if (flag) {
            copy = new File(dest, other.getName());
        }
        new FileOutputStream(copy).close(); // scope: out
    }

    /**
     * Review V2-005's guarded getter, re-judged in D-086 amendment 5 and qualified in amendment 6 (V2-019): with the
     * prefix bounded by a separator, the write after the join receives the earlier value, the destination folder (no
     * entry name reaches it), or the parent of a file checked to lie inside it, so no unchecked entry path reaches it.
     */
    static void helperGuardsAGetter(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        File selected = dest;
        if (insideBoundedOrFalse(dest, out)) {
            selected = out.getParentFile();
        }
        new FileOutputStream(selected).close(); // scope: in
    }

    /**
     * The same getter with an unbounded prefix (review V2-019): it accepts the sibling witness (`<dest>-x/y`), whose
     * parent lies outside, so the write is unsafe under the strict label; the scoped slot gives the union's verdict.
     */
    static void helperGuardsAGetterWithoutABoundary(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        File selected = dest;
        if (insideOrFalse(dest, out)) {
            selected = out.getParentFile();
        }
        new FileOutputStream(selected).close(); // scope: in
    }

    /** The guarded getter over the same unchecked file: that file reaches the write after the join. */
    static void helperGuardsAGetterOverTheSameEntry(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        File selected = out;
        if (insideBoundedOrFalse(dest, out)) {
            selected = out.getParentFile();
        }
        new FileOutputStream(selected).close(); // scope: out
    }

    /** The guarded getter over another entry's path: that unchecked path reaches the write after the join. */
    static void helperGuardsAGetterOverAnotherEntry(ZipEntry entry, ZipEntry other, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        File selected = new File(dest, other.getName());
        if (insideBoundedOrFalse(dest, out)) {
            selected = out.getParentFile();
        }
        new FileOutputStream(selected).close(); // scope: out
    }

    static void optionalCheckGuards(ZipEntry entry, File dest, boolean verify) throws IOException {
        File out = new File(dest, entry.getName());
        if (!optionalCheck(dest, out, verify)) {
            return;
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void checkChosenGuards(ZipEntry entry, File dest, boolean useDest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!checkChosen(dest, out, useDest)) {
            return;
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void overriddenCheckGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        Checker checker = new Unconditional();
        if (!checker.accepts(dest, out)) {
            return;
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperGuardsOnlyItsLogging(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (insideOrFalse(dest, out)) {
            log(out);
        } else {
            log(out);
        }
        new FileOutputStream(out).close(); // scope: out
    }

    /** Review V2-013's twin: the helper's result is ignored. */
    static void helperIgnoredALogAfterAnEarlierCopy(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        final File output = out;
        boolean valid = inside(dest, out);
        System.out.println(out);
        new FileOutputStream(output).close(); // scope: out
    }

    /** Review V2-014's twin: the helper's result is ignored. */
    static void helperIgnoredTheNamesWrite(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        boolean valid = inside(dest, out);
        new FileOutputStream(out.getPath()).close(); // scope: out
    }

    /** The guarded getter of the name (a String), written after the join: its earlier value is untainted too. */
    static void helperGuardsANameGetter(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        String name = dest.getPath();
        if (insideBoundedOrFalse(dest, out)) {
            name = out.getPath();
        }
        new FileOutputStream(name).close(); // scope: in
    }

    /** Review V2-016's twins: the helper's result is ignored. */
    static void helperIgnoredAWriteThenItsPathIsLogged(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!entry.getName().endsWith("/")) {
            boolean valid = inside(dest, out);
            new FileOutputStream(out).close(); // scope: out
        }
        System.out.println(out.getAbsolutePath());
    }

    static void helperIgnoredAWriteLoggedInFinally(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        try {
            boolean valid = inside(dest, out);
            new FileOutputStream(out).close(); // scope: out
        } finally {
            System.out.println(out);
        }
    }

    static void helperIgnoredAWriteLoggedAfterACatch(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        try {
            boolean valid = inside(dest, out);
            new FileOutputStream(out).close(); // scope: out
        } catch (IOException skipped) {
            System.err.println(skipped);
        }
        System.out.println(out);
    }

    static void helperFailingBranchWrites(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (insideOrFalse(dest, out)) {
            System.out.println("inside");
        } else {
            new FileOutputStream(out).close(); // scope: out
        }
    }

    static void helperGuardsThenMaybeReassigned(ZipEntry entry, ZipEntry other, File dest, boolean flag)
            throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        if (flag) {
            out = new File(dest, other.getName());
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperGuardsThenReassigned(ZipEntry entry, ZipEntry other, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        out = new File(dest, other.getName());
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperFlagGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!checkedFlag(dest, out)) {
            throw new IOException("disabled");
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperTrueEitherWayGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!checkedThenTrue(dest, out)) {
            throw new IOException("unreachable");
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperResultIgnored(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        insideOrFalse(dest, out);
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperReturnIgnored(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        inside(dest, out);
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperAbsoluteIgnored(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        insideAbsolute(dest, out);
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperOtherValue(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        File other = new File(dest, "index");
        if (!inside(dest, other)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void helperAfterTheWrite(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        new FileOutputStream(out).close(); // scope: out
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: in
    }

    static void inlineCanonical(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void inlineAbsolute(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!out.getAbsolutePath().startsWith(dest.getAbsolutePath())) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // scope: out
    }

    static void voidHelperAbsolute(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        requireInsideAbsolute(dest, out);
        new FileOutputStream(out).close(); // scope: out
    }

    /** A boolean method whose own inline check guards its own write, whatever its caller does with its result. */
    static boolean writeIfInside(File dest, File out) throws IOException {
        if (!out.getAbsolutePath().startsWith(dest.getAbsolutePath())) {
            return false;
        }
        new FileOutputStream(out).close(); // scope: out
        return true;
    }

    static void callsWriteIfInside(ZipEntry entry, File dest) throws IOException {
        if (!writeIfInside(dest, new File(dest, entry.getName()))) {
            throw new IOException("outside");
        }
    }
}
