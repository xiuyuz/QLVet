import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;

/**
 * Where the root of a helper's containment check comes from (review V2-027). Each caller builds a file from an archive
 * entry name, checks it with `inside`, and writes it on the line marked `// write <caller>`. A containment check proves
 * containment only in a trusted root: the caller's parameter, a field, or a child of one named by constants. The
 * others take the root from the entry name, from the candidate itself (its parent, or the candidate as its own root),
 * or from a method call.
 */
public class RootOrigin {

    File destination;                                                                   // a field root

    static boolean inside(File candidate, File root) throws IOException {
        return candidate.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator);
    }

    static File destinationOf(File base) {                                              // a method call
        return base;
    }

    // -- trusted roots ---------------------------------------------------------------------------------------------

    static void parameterRoot(ZipEntry e, File dest) throws IOException {             // the caller's parameter
        File f = new File(dest, e.getName());
        if (!inside(f, dest)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write parameterRoot
    }

    static void constantChildRoot(ZipEntry e, File dest) throws IOException {         // a child named by a constant
        File root = new File(dest, "out");
        File f = new File(root, e.getName());
        if (!inside(f, root)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write constantChildRoot
    }

    void fieldRoot(ZipEntry e) throws IOException {                                     // a field
        File f = new File(destination, e.getName());
        if (!inside(f, destination)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write fieldRoot
    }

    // -- untrusted roots -------------------------------------------------------------------------------------------

    static void taintedRoot(ZipEntry e, File base) throws IOException {                // the entry name's
        File root = new File(base, e.getName());
        File f = new File(root, "data.bin");
        if (!inside(f, root)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write taintedRoot
    }

    static void ownParentLocal(ZipEntry e, File dest) throws IOException {             // the candidate's parent
        File f = new File(dest, e.getName());
        if (!inside(f, f.getParentFile())) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write ownParentLocal
    }

    static void ownParentParameter(File f) throws IOException {                         // the same, f a parameter
        if (!inside(f, f.getParentFile())) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write ownParentParameter
    }

    static void ownRoot(File f) throws IOException {                                    // the candidate's own base
        File data = new File(f, "data.bin");
        if (!inside(data, f)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(data).close(); // write ownRoot
    }

    static void getterRoot(ZipEntry e, File base) throws IOException {                 // a method call's
        File root = destinationOf(base);
        File f = new File(root, e.getName());
        if (!inside(f, root)) {
            throw new IOException("outside the destination");
        }
        new FileOutputStream(f).close(); // write getterRoot
    }

    static void receive(ZipEntry e, File dest) throws IOException {
        ownParentParameter(new File(dest, e.getName()));
        ownRoot(new File(dest, e.getName()));
    }
}
