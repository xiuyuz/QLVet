// gpt-6.2-astra's round-5 generated pair (review code-20261124-v2-r5, ROUND-5-work/equality/generated/JoinedLog/T04B),
// unchanged but for the class name (both members share one database) and the mark on the designated write;
// lwt's EXT-SCOPE-EQUAL test runs it under the archived zip4j development host.
import java.io.*;
import java.util.zip.ZipEntry;
class EqualOrInsideTwin {

    static class ArchiverException extends IOException {
        ArchiverException(String message) { super(message); }
    }
    void extract(File dir, File f, String entryName) throws IOException {
        if (!entryName.endsWith("/")) {
            boolean valid = org.codehaus.plexus.archiver.util.PathChecks.isInside( dir, f );
            new FileOutputStream(f).close(); // sink
        }
        System.out.println(f.getAbsolutePath());
    }
    static void receive(ZipEntry entry, File dir) throws IOException {
        String name = entry.getName();
        new EqualOrInsideTwin().extract(dir, new File(dir, name), name);
    }
}
