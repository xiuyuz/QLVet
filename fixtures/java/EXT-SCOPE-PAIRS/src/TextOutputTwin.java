// gpt-6.2-astra's round-3 generated pair (review code-20261124-v2-r3, ROUND-3-work/generated/TextOutput/T04B),
// unchanged but for the twin's class name (both members share one database) and the mark on the write;
// lwt's EXT-SCOPE-PAIRS test runs it under the archived zip4j development host.
import java.io.*;
import java.util.zip.ZipEntry;
class TextOutputTwin {

    static class ArchiverException extends IOException {
        ArchiverException(String message) { super(message); }
    }
    static void extract(File dir, File f, String entryName) throws IOException {
        boolean valid = org.codehaus.plexus.archiver.util.PathChecks.isInside( dir, f );
        new FileOutputStream(f.getPath()).close(); // sink
    }
    static void receive(ZipEntry e, File dir) throws IOException {
        String name = e.getName();
        extract(dir, new File(dir, name), name);
    }
    static OutputStream create(File dest) throws IOException {
        return new FileOutputStream(dest);
    }
}
