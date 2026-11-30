// D-086 amendment 6's positive control beside gpt-6.2-astra's round-5 pair (AbsoluteGuard, AbsoluteGuardTwin): a
// candidate canonicalized first and then checked through getAbsolutePath, already resolved. The marked lines are the
// writes.
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;

class CanonicalAbsolute {
    static boolean canonicalPrefix(File root, File candidate) throws IOException {
        File c = candidate.getCanonicalFile();
        return c.getAbsolutePath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static boolean canonicalPrefixInline(File root, File candidate) throws IOException {
        return candidate.getCanonicalFile().getAbsolutePath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static void extract(File dir, File f) throws IOException {
        if (!canonicalPrefix(dir, f)) {
            throw new IOException("outside");
        }
        new FileOutputStream(f).close(); // sink extract
    }

    static void extractInline(File dir, File f) throws IOException {
        if (!canonicalPrefixInline(dir, f)) {
            throw new IOException("outside");
        }
        new FileOutputStream(f).close(); // sink extractInline
    }

    static void receive(ZipEntry entry, File dir) throws IOException {
        File f = new File(dir, entry.getName());
        extract(dir, f);
        extractInline(dir, f);
    }
}
