// gpt-6.2-astra's round-4 generated pair (review code-20261124-v2-r4, ROUND-4-work/join/generated/CatchLog/T04),
// unchanged but for the twin's class name (both members share one database) and the mark on the write;
// lwt's EXT-SCOPE-JOIN test runs it under the archived zip4j development host.
import java.io.*;
import java.util.zip.ZipEntry;
class CatchLog {

    static class ArchiverException extends IOException {
        ArchiverException(String message) { super(message); }
    }
    static void extract(File dir, File f, String entryName) throws IOException {
        try {
            if ( !org.codehaus.plexus.archiver.util.PathChecks.isInside( dir, f ) )
            {
                throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );
            }
            new FileOutputStream(f).close(); // sink
        } catch (IOException skipped) {
            System.err.println(skipped);
        }
        System.out.println(f);
    }
    static void receive(ZipEntry entry, File dir) throws IOException {
        String name = entry.getName();
        extract(dir, new File(dir, name), name);
    }
}
