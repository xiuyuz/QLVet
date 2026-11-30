import java.io.File;
import java.io.IOException;

/**
 * Review REF-001 to REF-003 (gpt-6.2-astra, 22 Nov): uses the reference rule must leave visible, beside uses it must
 * protect. No file operations: `observe` is the use, run by the probe host. Each use is marked with its verdict.
 */
class Inspection {
    static void observe(File value) {}
    static void validate(File folder, File item) throws IOException {
        if (!item.getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) {
            throw new IOException();
        }
    }
    static void normal(File folder, File item) throws IOException {
        validate(folder, item);
        observe(item); // expect: quiet
    }
    static void caught(File folder, File item) {
        try {
            validate(folder, item);
        } catch (IOException ignored) {
        }
        observe(item); // expect: alert
    }
    static void inHandler(File folder, File item) {
        try {
            validate(folder, item);
        } catch (IOException ignored) {
            observe(item); // expect: alert
        }
    }
    static void inFinally(File folder, File item) throws IOException {
        try {
            validate(folder, item);
        } finally {
            observe(item); // expect: alert
        }
    }
    static void rethrown(File folder, File item) {
        try {
            validate(folder, item);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        observe(item); // expect: quiet
    }
    static File current;
    static void changedStatic(File folder, File replacement) throws IOException {
        if (!current.getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) return;
        current = replacement;
        observe(current); // expect: alert
    }
    static void changedLocal(File folder, File item, File replacement) throws IOException {
        if (!item.getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) return;
        item = replacement;
        observe(item); // expect: alert
    }
    static final class Cursor {
        File[] values;
        int index;
        File next() { return values[index++]; }
    }
    static void advancing(File folder, Cursor cursor) throws IOException {
        if (!cursor.next().getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) return;
        observe(cursor.next()); // expect: alert
    }
    static final class Header {
        File file;
        File getFile() { return file; }
    }
    static void getter(File folder, Header header) throws IOException {
        if (!header.getFile().getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) return;
        observe(header.getFile()); // expect: quiet
    }
    static void offset(File folder, File item, int offset) throws IOException {
        if (!item.getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator, offset)) return;
        observe(item); // expect: alert
    }
    static void anyAbsolute(File item) throws IOException {
        if (!item.getCanonicalPath().startsWith(File.separator)) return;
        observe(item); // expect: alert
    }
    static void canonicalAlias(File folder, File item) throws IOException {
        final File canon = item.getCanonicalFile();
        if (!canon.getPath().startsWith(folder.getCanonicalPath() + File.separator)) return;
        observe(item); // expect: quiet
    }
    static void later(File folder, File item) throws IOException {
        observe(item); // expect: alert
        validate(folder, item);
    }
    static void fieldLater(File folder, File item, File replacement) throws IOException {
        current = item;
        if (!current.getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) return;
        current = replacement;
        observe(current); // expect: alert
    }
    static void changeCurrent(File next) { current = next; }
    static void fieldViaSetter(File folder, File replacement) throws IOException {
        if (!current.getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) return;
        changeCurrent(replacement);
        observe(current); // expect: alert
    }
    static boolean chooses(File root, File x, File alternate, boolean useAlternate) throws IOException {
        if (useAlternate) x = alternate;
        return x.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator);
    }
    static void parameterMerge(File root, File x, File alternative, boolean which) throws IOException {
        if (!chooses(root, x, alternative, which)) return;
        observe(x); // expect: alert
    }
    static File combine(String first, String... rest) {
        return new File(first + String.join("", rest));
    }
    static void distinctVarargs(File folder, String name) throws IOException {
        if (!combine(name).getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) return;
        observe(combine(name, "suffix")); // expect: alert
    }
    static void embeddedConversion(String base, String component) throws IOException {
        File a = new File(base + component);
        File b = new File(base + new File(component).getAbsolutePath());
        if (!a.getCanonicalPath().startsWith(new File(base).getCanonicalPath() + File.separator)) return;
        observe(b); // expect: alert
    }
    static void rebuilt(String base, String component) throws IOException {
        File a = new File(base + component);
        if (!new File(base + component).getCanonicalPath().startsWith(new File(base).getCanonicalPath() + File.separator)) return;
        observe(a); // expect: quiet
    }
    static void canonicalAbsolute(File item) throws IOException {
        if (!item.getCanonicalPath().startsWith("/")) return;
        observe(item); // expect: alert
    }
    static void unrelatedFolder(File intended, File other, String name) throws IOException {
        File item = new File(intended, name);
        if (!item.getCanonicalPath().startsWith(other.getCanonicalPath() + File.separator)) return;
        observe(item); // expect: alert
    }
    static void intendedFolder(File intended, String name) throws IOException {
        File item = new File(intended, name);
        if (!item.getCanonicalPath().startsWith(intended.getCanonicalPath() + File.separator)) return;
        observe(item); // expect: quiet
    }
    static void savedBoolean(File folder, File item) throws IOException {
        boolean ok = item.getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator);
        if (!ok) return;
        observe(item); // expect: quiet
    }
}
