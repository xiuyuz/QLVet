import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;

/**
 * The check-reads increment's regressions, run under a host that flags the check's own reads (Widoco draw 1's
 * archived host: the receivers of getCanonicalPath, getAbsolutePath and toPath are sinks there). Each caller takes an
 * archive entry name, builds a file under the destination, and writes it on the line marked `// write <caller>`;
 * each caller has its own helper, except the two callers of `insideShared`. Check reads were dropped after review
 * round 7 (D-086 amendment 10); the fixture stays as a restriction fixture for the method's scoped slot.
 */
public class CheckReads {

    // -- helpers whose candidate reads only feed the deciding check ------------------------------------------------

    static boolean insideDirect(File candidate, File root) throws IOException {         // the direct return
        return candidate.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static boolean insideEarly(File candidate, File root) throws IOException {          // the early return
        if (!candidate.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator)) {
            return false;
        }
        return true;
    }

    static boolean insideLocal(File candidate, File root) throws IOException {          // a local variable
        String c = candidate.getCanonicalPath();
        return c.startsWith(root.getCanonicalPath() + File.separator);
    }

    static boolean insideEqual(File candidate, File root) throws IOException {          // equality, then the bounded test
        String c = candidate.getCanonicalPath();
        String r = root.getCanonicalPath();
        if (c.equals(r)) {
            return true;
        }
        return c.startsWith(r + File.separator);
    }

    static boolean insidePath(File candidate, File root) {                              // Path conversions
        return candidate.toPath().normalize().startsWith(root.toPath().normalize());
    }

    static boolean insideShared(File candidate, File root) throws IOException {         // two callers
        return candidate.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static boolean insideIgnored(File candidate, File root) throws IOException {        // its only caller ignores it
        return candidate.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static boolean insideRoot(File candidate, File root) throws IOException {           // its root is tainted
        return candidate.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator);
    }

    // -- helpers that must keep their reads visible -------------------------------------------------------------------

    static boolean insideAbsolute(File candidate, File root) {                          // unresolved: keeps `..`
        return candidate.getAbsolutePath().startsWith(root.getAbsolutePath() + File.separator);
    }

    static boolean insideTwice(File candidate, File root) throws IOException {          // a second read (a log)
        System.out.println("checking " + candidate.getName());
        return candidate.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static boolean insideWrites(File candidate, File root) throws IOException {         // a write through the parameter
        candidate.getParentFile().mkdirs();
        return candidate.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static boolean insideAssigns(File candidate, File root) throws IOException {        // reassigns the parameter
        candidate = candidate.getCanonicalFile();
        return candidate.getPath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static boolean insideEscapes(File candidate, File root) throws IOException {        // a resolved form escapes
        String c = candidate.getCanonicalPath();
        last = c;
        return c.startsWith(root.getCanonicalPath() + File.separator);
    }

    static String last;

    // -- callers -------------------------------------------------------------------------------------------------------

    static void direct(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideDirect(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write direct
    }

    static void early(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideEarly(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write early
    }

    static void local(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideLocal(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write local
    }

    static void equal(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideEqual(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write equal
    }

    static void path(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insidePath(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write path
    }

    static void sharedSafe(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideShared(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write sharedSafe
    }

    static void sharedTwin(ZipEntry e, File dest) throws IOException {                 // T04B: the result ignored
        File f = new File(dest, e.getName());
        insideShared(f, dest);
        new FileOutputStream(f).close(); // write sharedTwin
    }

    static void ignoredTwin(ZipEntry e, File dest) throws IOException {                // T04B: the result ignored
        File f = new File(dest, e.getName());
        insideIgnored(f, dest);
        new FileOutputStream(f).close(); // write ignoredTwin
    }

    static void taintedRoot(ZipEntry e, File base) throws IOException {                // the root is the entry's
        File root = new File(base, e.getName());
        File f = new File(root, "data.bin");
        if (!insideRoot(f, root)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write taintedRoot
    }

    static void absolute(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideAbsolute(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write absolute
    }

    static void twice(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideTwice(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write twice
    }

    static void writes(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideWrites(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write writes
    }

    static void assigns(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideAssigns(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write assigns
    }

    static void escapes(ZipEntry e, File dest) throws IOException {
        File f = new File(dest, e.getName());
        if (!insideEscapes(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write escapes
    }
}
