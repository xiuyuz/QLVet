// gpt-6.2-astra's round-2 probe program (review code-20261124-v2-r2, ROUND-2-probes/ScopeCases.java), unchanged
// below this comment; lwt's EXT-SCOPE-ZIP4J test runs it under the archived zip4j development host.
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;

// Input for static extraction only. Each marked line is a sink in the archived zip4j query.
class ScopeCases {
    static boolean inside(File dir, File file) throws IOException {
        return file.getCanonicalPath().startsWith(dir.getCanonicalPath());
    }

    static boolean early(File dir, File file) throws IOException {
        if (!file.getCanonicalPath().startsWith(dir.getCanonicalPath())) return false;
        return true;
    }

    static boolean outside(File dir, File file) throws IOException {
        if (!file.getCanonicalPath().startsWith(dir.getCanonicalPath())) return true;
        return false;
    }

    static boolean optionalCheck(File dir, File file, boolean verify) throws IOException {
        return verify ? file.getCanonicalPath().startsWith(dir.getCanonicalPath()) : true;
    }

    static boolean checkChosenFile(File dir, File file, boolean useDefault) throws IOException {
        if (useDefault) file = dir;
        return file.getCanonicalPath().startsWith(dir.getCanonicalPath());
    }

    static class Checker {
        boolean accepts(File dir, File file) throws IOException {
            return file.getCanonicalPath().startsWith(dir.getCanonicalPath());
        }
    }

    static class Unconditional extends Checker {
        @Override boolean accepts(File dir, File file) { return true; }
    }

    static void direct(File dir, File file) throws IOException {
        if (!inside(dir, file)) return;
        new FileOutputStream(file).close(); // sink direct
    }

    static void earlyReturn(File dir, File file) throws IOException {
        if (!early(dir, file)) return;
        new FileOutputStream(file).close(); // sink earlyReturn
    }

    static void inverted(File dir, File file) throws IOException {
        if (outside(dir, file)) return;
        new FileOutputStream(file).close(); // sink inverted
    }

    static void copied(File dir, File file) throws IOException {
        if (!inside(dir, file)) return;
        final File alias = file;
        new FileOutputStream(alias).close(); // sink copied
    }

    static void optional(File dir, File file, boolean verify) throws IOException {
        if (!optionalCheck(dir, file, verify)) return;
        new FileOutputStream(file).close(); // sink optional
    }

    static void differentParameter(File dir, File file, boolean useDefault) throws IOException {
        if (!checkChosenFile(dir, file, useDefault)) return;
        new FileOutputStream(file).close(); // sink differentParameter
    }

    static void differentOperation(File dir, File file) throws IOException {
        File selected = dir;
        if (early(dir, file)) {
            selected = file.getParentFile();
        }
        new FileOutputStream(selected).close(); // sink differentOperation
    }

    static void overridden(File dir, File file) throws IOException {
        Checker checker = new Unconditional();
        if (!checker.accepts(dir, file)) return;
        new FileOutputStream(file).close(); // sink overridden
    }

    static void prepare(ZipEntry entry, File dir, boolean flag) throws IOException {
        File file = new File(dir, entry.getName());
        direct(dir, file);
        earlyReturn(dir, file);
        inverted(dir, file);
        copied(dir, file);
        optional(dir, file, flag);
        differentParameter(dir, file, flag);
        differentOperation(dir, file);
        overridden(dir, file);
    }
}
