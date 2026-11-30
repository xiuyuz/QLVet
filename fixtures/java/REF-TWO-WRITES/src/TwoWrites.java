import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;

/** Per-use protection: each write is marked with the verdict a correct rule gives it under the CVE's own attack. */
public class TwoWrites {
    static boolean inside(File dest, File f) throws IOException {
        return f.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator);
    }

    static void bothGuarded(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // expect: quiet
        new FileOutputStream(out).close(); // expect: quiet
    }

    static void oneBranchGuarded(ZipEntry entry, File dest, boolean flag) throws IOException {
        File out = new File(dest, entry.getName());
        if (flag) {
            if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
                throw new IOException("outside");
            }
            new FileOutputStream(out).close(); // expect: quiet
        } else {
            new FileOutputStream(out).close(); // expect: alert
        }
    }

    static void nameReachesTwoFiles(ZipEntry entry, File dest, File backup) throws IOException {
        String name = entry.getName();
        File out = new File(dest, name);
        if (!inside(dest, out)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // expect: quiet
        new FileOutputStream(new File(backup, name)).close(); // expect: alert
    }

    static void writeThenCheck(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        new FileOutputStream(out).close(); // expect: alert
        if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // expect: quiet
    }

    static void ignoredResult(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        boolean ok = out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator);
        new FileOutputStream(out).close(); // expect: alert
    }

    static void noSeparator(ZipEntry entry, File dest) throws IOException {
        File out = new File(dest, entry.getName());
        if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
            throw new IOException("outside");
        }
        new FileOutputStream(out).close(); // expect: quiet; strict: alert
    }
}
