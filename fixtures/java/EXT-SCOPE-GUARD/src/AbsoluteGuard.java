// gpt-6.2-astra's round-5 generated pair (review code-20261124-v2-r5, ROUND-5-work/guard/generated/JoinedLog/T04),
// unchanged but for the class name (both members share one database) and the mark on the designated write;
// lwt's EXT-SCOPE-GUARD test runs it under the archived zip4j development host.
import java.io.*;
import java.util.zip.ZipEntry;
class AbsoluteGuard {

    static class ArchiverException extends IOException {
        ArchiverException(String message) { super(message); }
    }
    static boolean absolutePrefix(File root, File candidate) {
        return candidate.getAbsolutePath().startsWith(root.getAbsolutePath());
    }
    void extract(File dir, File f, String entryName) throws IOException {
        final boolean directoryEntry = entryName.endsWith("/");
            if ( !org.codehaus.plexus.archiver.util.PathChecks.isInside( dir, f ) )
            {
                throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );
            }
        if (!directoryEntry) {
            if (!absolutePrefix(dir, f)) {
                throw new ArchiverException("outside");
            }
            new FileOutputStream(f).close(); // sink
        } else {
            f.mkdirs();
        }
        System.out.println(f.getAbsolutePath());
    }
    static void receive(ZipEntry entry, File dir) throws IOException {
        String name = entry.getName();
        new AbsoluteGuard().extract(dir, new File(dir, name), name);
    }
}
