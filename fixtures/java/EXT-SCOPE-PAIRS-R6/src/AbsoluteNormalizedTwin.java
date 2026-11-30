// gpt-6.2-astra's round-6 anchor/twin program (review code-20261125-v2-r6c, ROUND-6-work/resolved-pairs/src/AbsoluteNormalizedTwin.java),
// unchanged; lwt's EXT-SCOPE-PAIRS-R6 test runs it under the archived zip4j development host.
import java.io.*;
import java.util.zip.ZipEntry;
class AbsoluteNormalizedTwin {

    static class ArchiverException extends IOException {
        ArchiverException(String message) { super(message); }
    }
    void extract(File dir, File raw, String entryName) throws IOException {
        final File f = raw.toPath().toAbsolutePath().normalize().toFile();
        if (!entryName.endsWith("/")) {
            boolean valid = org.codehaus.plexus.archiver.util.AbsoluteNormalizedCheck.isInside( dir, f );
            new FileOutputStream(f).close(); // sink
        }
        System.out.println(f.getAbsolutePath());
    }
    static void receive(ZipEntry entry, File dir) throws IOException {
        String name = entry.getName();
        new AbsoluteNormalizedTwin().extract(dir, new File(dir, name), name);
    }
}
