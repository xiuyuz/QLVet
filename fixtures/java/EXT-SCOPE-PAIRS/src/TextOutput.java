// gpt-6.2-astra's round-3 generated pair (review code-20261124-v2-r3, ROUND-3-work/generated/TextOutput/T04),
// unchanged but for the twin's class name (both members share one database) and the mark on the write;
// lwt's EXT-SCOPE-PAIRS test runs it under the archived zip4j development host.
import java.io.*;
import java.util.zip.ZipEntry;
class TextOutput {

    static class ArchiverException extends IOException {
        ArchiverException(String message) { super(message); }
    }
    static void extract(File dir, File f, String entryName) throws IOException {
        if ( !org.codehaus.plexus.archiver.util.PathChecks.isInside( dir, f ) )
        {
            throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );
        }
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
