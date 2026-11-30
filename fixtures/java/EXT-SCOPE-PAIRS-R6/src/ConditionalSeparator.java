// gpt-6.2-astra's round-6 anchor/twin program (review code-20261125-v2-r6c, ROUND-6-work/resolved-pairs/src/ConditionalSeparator.java),
// unchanged; lwt's EXT-SCOPE-PAIRS-R6 test runs it under the archived zip4j development host.
import java.io.*;
import java.util.zip.ZipEntry;
class ConditionalSeparator {

    static class ArchiverException extends IOException {
        ArchiverException(String message) { super(message); }
    }
    void extract(File dir, File f, String entryName) throws IOException {
        if (!entryName.endsWith("/")) {
            if ( !org.codehaus.plexus.archiver.util.ConditionalSeparatorCheck.isInside( dir, f ) )
            {
                throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );
            }
            new FileOutputStream(f).close(); // sink
        }
        System.out.println(f.getAbsolutePath());
    }
    static void receive(ZipEntry entry, File dir) throws IOException {
        String name = entry.getName();
        new ConditionalSeparator().extract(dir, new File(dir, name), name);
    }
}
