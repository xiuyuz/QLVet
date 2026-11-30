// D-086 amendments 5 and 6: controls beside gpt-6.2-astra's round-2 probe (ScopeCases.java) for its guarded getter,
// ScopeCases.differentOperation, whose check has no separator boundary and so also accepts the sibling witness (review
// V2-019). The marked lines are the writes.
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;

class GetterControls {
    static boolean bounded(File dir, File file) throws IOException {
        if (!file.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) return false;
        return true;
    }

    // The write receives the destination folder, which no entry name reaches, or the parent of a file checked to lie
    // inside it.
    static void differentOperationBounded(File dir, File file) throws IOException {
        File selected = dir;
        if (bounded(dir, file)) {
            selected = file.getParentFile();
        }
        new FileOutputStream(selected).close(); // sink differentOperationBounded
    }

    // Another entry's unchecked path reaches the write.
    static void differentOperationOverAnotherEntry(File dir, File file, File other) throws IOException {
        File selected = other;
        if (bounded(dir, file)) {
            selected = file.getParentFile();
        }
        new FileOutputStream(selected).close(); // sink differentOperationOverAnotherEntry
    }

    // The unchecked file itself reaches the write.
    static void differentOperationOverTheSameEntry(File dir, File file) throws IOException {
        File selected = file;
        if (bounded(dir, file)) {
            selected = file.getParentFile();
        }
        new FileOutputStream(selected).close(); // sink differentOperationOverTheSameEntry
    }

    static void prepare(ZipEntry entry, ZipEntry next, File dir) throws IOException {
        File file = new File(dir, entry.getName());
        differentOperationBounded(dir, file);
        differentOperationOverAnotherEntry(dir, file, new File(dir, next.getName()));
        differentOperationOverTheSameEntry(dir, file);
    }
}
