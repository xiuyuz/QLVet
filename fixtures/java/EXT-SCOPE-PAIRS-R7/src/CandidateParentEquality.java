// A twin of gpt-6.2-astra's round-7 ParentEquality (review code-20261125-v2-r7): the candidate's parent equals the root.
// lwt's EXT-SCOPE-PAIRS-R7 test runs it under the archived zip4j development host.
import java.io.*;
import java.util.zip.ZipEntry;
class CandidateParentEquality {

    static class ArchiverException extends IOException {
        ArchiverException(String message) { super(message); }
    }
    void extract(File dir, File raw, String entryName) throws IOException {
        final File f = raw.getCanonicalFile();
        if (!entryName.endsWith("/")) {
            if ( !org.codehaus.plexus.archiver.util.CandidateParentEqualityCheck.isInside( dir, f ) )
            {
                throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );
            }
            new FileOutputStream(f).close(); // sink
        }
        System.out.println(f.getAbsolutePath());
    }
    static void receive(ZipEntry entry, File dir) throws IOException {
        String name = entry.getName();
        new CandidateParentEquality().extract(dir, new File(dir, name), name);
    }
}
