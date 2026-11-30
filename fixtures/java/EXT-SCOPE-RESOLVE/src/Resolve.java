import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Objects;
import java.util.zip.ZipEntry;

/**
 * The scope's own conditions on a helper's check (D-086 amendments 6 to 8; reviews V2-017, V2-018, V2-020 and V2-021
 * with Neon's points), each helper called once before a write: "keep" where the scope keeps an entry's protection of the write,
 * "drop" where it removes it. EXT-SCOPE's probe query is the host; a permissive entry protects every read.
 */
public class Resolve {
    static boolean canonical;

    /** A user method named `normalize`, which resolves nothing. */
    static class Lexical {
        final String path;

        Lexical(String path) {
            this.path = path;
        }

        String normalize() {
            return path;
        }
    }

    // ---- V2-017: the candidate, not the root, must be resolved ----------------------------------------------------

    static boolean rootOnlyResolved(File dir, File candidate) throws IOException {
        return candidate.getAbsolutePath().startsWith(dir.getCanonicalPath() + File.separator);
    }

    static boolean absoluteOnly(File dir, File candidate) {
        return candidate.getAbsolutePath().startsWith(dir.getAbsolutePath() + File.separator);
    }

    static boolean canonicalLocal(File dir, File candidate) throws IOException {
        File c = candidate.getCanonicalFile();
        return c.getAbsolutePath().startsWith(dir.getCanonicalPath() + File.separator);
    }

    static boolean canonicalOnOnePath(File dir, File candidate) throws IOException {
        File c = candidate;
        if (canonical) {
            c = candidate.getCanonicalFile();
        }
        return c.getAbsolutePath().startsWith(dir.getCanonicalPath() + File.separator);
    }

    static boolean userNormalize(File dir, File candidate) throws IOException {
        return new Lexical(candidate.getAbsolutePath()).normalize().startsWith(dir.getCanonicalPath() + File.separator);
    }

    static boolean normalizeThenAbsolute(File dir, File candidate) {
        return candidate.toPath().normalize().toAbsolutePath().startsWith(dir.toPath().toAbsolutePath().normalize());
    }

    static boolean absoluteThenNormalize(File dir, File candidate) {
        return candidate.toPath().toAbsolutePath().normalize().startsWith(dir.toPath().toAbsolutePath().normalize());
    }

    static void rootOnlyResolvedGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!rootOnlyResolved(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // drop
    }

    static void canonicalLocalGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!canonicalLocal(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void canonicalOnOnePathGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!canonicalOnOnePath(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // drop
    }

    static void userNormalizeGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!userNormalize(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // drop
    }

    static void normalizeThenAbsoluteGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!normalizeThenAbsolute(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // drop
    }

    static void absoluteThenNormalizeGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!absoluteThenNormalize(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    // ---- V2-017: a candidate resolved at the call site, per call ------------------------------------------------------

    static void callerCanonicalizes(ZipEntry entry, File dest) throws IOException {
        File c = new File(dest, entry.getName()).getCanonicalFile();
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // keep
    }

    static void callerCanonicalizesOnOnePath(ZipEntry entry, File dest) throws IOException {
        File c = new File(dest, entry.getName());
        if (canonical) {
            c = c.getCanonicalFile();
        }
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // drop
    }

    static void callerAppendsAfterCanonicalizing(ZipEntry entry, File dest) throws IOException {
        File c = new File(dest.getCanonicalFile(), entry.getName());
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // drop
    }

    static void callerDoesNotCanonicalize(ZipEntry entry, File dest) throws IOException {
        File c = new File(dest, entry.getName());
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // drop
    }

    // ---- V2-018: an equality of the same resolved candidate and root ------------------------------------------------

    static boolean equalsOrPrefix(File dir, File candidate) throws IOException {
        String c = candidate.getCanonicalPath();
        String root = dir.getCanonicalPath();
        return c.equals(root) || c.startsWith(root + File.separator);
    }

    static boolean rootEqualsCandidate(File dir, File candidate) throws IOException {
        if (dir.getCanonicalFile().equals(candidate.getCanonicalFile())) {
            return true;
        }
        return candidate.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator);
    }

    static boolean objectsEqualsAcrossForms(File dir, File candidate) throws IOException {
        Path real = candidate.toPath().toRealPath();
        if (Objects.equals(dir.toPath().toRealPath(), real)) {
            return true;
        }
        return candidate.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator);
    }

    static boolean ternarySeparator(File dir, File candidate) throws IOException {
        String root = dir.getCanonicalPath();
        String prefix = root.endsWith(File.separator) ? root : root + File.separator;
        String c = candidate.getCanonicalPath();
        if (c.equals(root)) {
            return true;
        }
        return c.startsWith(prefix);
    }

    static boolean negatedEquality(File dir, File candidate) throws IOException {
        if (!candidate.getCanonicalFile().equals(dir.getCanonicalFile())) {
            return true;
        }
        return candidate.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator);
    }

    static boolean unresolvedEquality(File dir, File candidate) throws IOException {
        if (candidate.getAbsoluteFile().equals(dir.getCanonicalFile())) {
            return true;
        }
        return candidate.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator);
    }

    /** Inverted: returns false, its passing value, for the root itself or a path inside it. */
    static boolean outsideUnlessEqual(File dir, File candidate) throws IOException {
        if (candidate.getCanonicalFile().equals(dir.getCanonicalFile())) {
            return false;
        }
        if (!candidate.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {
            return true;
        }
        return false;
    }

    /** Inverted, but its passing value on the equality's false branch: anything but the root passes. */
    static boolean outsideUnlessNotEqual(File dir, File candidate) throws IOException {
        if (!candidate.getCanonicalFile().equals(dir.getCanonicalFile())) {
            return false;
        }
        if (!candidate.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {
            return true;
        }
        return false;
    }

    static void equalsOrPrefixGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!equalsOrPrefix(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void rootEqualsCandidateGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!rootEqualsCandidate(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void objectsEqualsAcrossFormsGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!objectsEqualsAcrossForms(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void ternarySeparatorGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!ternarySeparator(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void negatedEqualityGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!negatedEquality(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // drop
    }

    static void unresolvedEqualityGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!unresolvedEquality(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // drop
    }

    static void outsideUnlessEqualGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (outsideUnlessEqual(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void outsideUnlessNotEqualGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (outsideUnlessNotEqual(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // drop
    }

    // ---- V2-017: conversions at the call site that keep the resolution, and those that append a child -----------------

    static void callerFileOfCanonicalPath(ZipEntry entry, File dest) throws IOException {
        File c = new File(new File(dest, entry.getName()).getCanonicalPath());
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // keep
    }

    static void callerPathsGetOfCanonicalPath(ZipEntry entry, File dest) throws IOException {
        File c = Paths.get(new File(dest, entry.getName()).getCanonicalPath()).toFile();
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // keep
    }

    static void callerPathOfCanonicalPath(ZipEntry entry, File dest) throws IOException {
        File c = Path.of(new File(dest, entry.getName()).getCanonicalPath()).toFile();
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // keep
    }

    static void callerPathsGetAChild(ZipEntry entry, File dest) throws IOException {
        File c = Paths.get(dest.getCanonicalPath(), entry.getName()).toFile();
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // drop
    }

    static void callerResolvesAChild(ZipEntry entry, File dest) throws IOException {
        File c = dest.getCanonicalFile().toPath().resolve(entry.getName()).toFile();
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // drop
    }

    // ---- V2-020: absolute before normalize, at the call site ----------------------------------------------------------

    static void callerAbsoluteThenNormalize(ZipEntry entry, File dest) throws IOException {
        File c = new File(dest, entry.getName()).toPath().toAbsolutePath().normalize().toFile();
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // keep
    }

    static void callerNormalizesARelativePath(ZipEntry entry, File dest) throws IOException {
        File c = new File(dest, entry.getName()).toPath().normalize().toFile();
        if (!absoluteOnly(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // drop
    }

    // ---- V2-018: the root's separator by `concat`, by a conditional append, by `+=` -----------------------------------

    static boolean concatRoot(File dir, File candidate) throws IOException {
        if (candidate.getCanonicalFile().equals(dir.getCanonicalFile())) {
            return true;
        }
        return candidate.getCanonicalPath().startsWith(dir.getCanonicalPath().concat(File.separator));
    }

    static boolean conditionalSeparator(File dir, File candidate) throws IOException {
        String root = dir.getCanonicalPath();
        if (candidate.getCanonicalFile().equals(dir.getCanonicalFile())) {
            return true;
        }
        if (!root.endsWith(File.separator)) {
            root = root + File.separator;
        }
        return candidate.getCanonicalPath().startsWith(root);
    }

    static boolean conditionalAppend(File dir, File candidate) throws IOException {
        String root = dir.getCanonicalPath();
        if (candidate.getCanonicalFile().equals(dir.getCanonicalFile())) {
            return true;
        }
        if (!root.endsWith(File.separator)) {
            root += File.separator;
        }
        return candidate.getCanonicalPath().startsWith(root);
    }

    static boolean conditionalOtherRoot(File dir, File other, File candidate) throws IOException {
        String root = dir.getCanonicalPath();
        if (candidate.getCanonicalFile().equals(dir.getCanonicalFile())) {
            return true;
        }
        if (!root.endsWith(File.separator)) {
            root = other.getCanonicalPath() + File.separator;
        }
        return candidate.getCanonicalPath().startsWith(root);
    }

    static void concatRootGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!concatRoot(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void conditionalSeparatorGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!conditionalSeparator(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void conditionalAppendGuards(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!conditionalAppend(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // keep
    }

    static void conditionalOtherRootGuards(ZipEntry entry, File dest, File other) throws IOException {
        File out = new File(dest, entry.getName());
        if (!conditionalOtherRoot(dest, other, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // drop
    }

    // ---- V2-021: the equality's candidate resolved at the call site -------------------------------------------------

    static boolean equalOrAbsoluteInside(File dir, File candidate) throws IOException {
        if (candidate.equals(dir.getCanonicalFile())) {
            return true;
        }
        return candidate.getAbsolutePath().startsWith(dir.getCanonicalPath() + File.separator);
    }

    static void callerEquality(ZipEntry entry, File dest) throws IOException {
        File c = new File(dest, entry.getName()).getCanonicalFile();
        if (!equalOrAbsoluteInside(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // keep
    }

    static void callerEqualityUnresolved(ZipEntry entry, File dest) throws IOException {
        File c = new File(dest, entry.getName());
        if (!equalOrAbsoluteInside(dest, c)) {
            throw new IOException("outside");
        }
        new FileOutputStream(c).close(); // drop
    }
}
