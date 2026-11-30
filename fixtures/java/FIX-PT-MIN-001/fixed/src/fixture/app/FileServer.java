package fixture.app;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import javax.servlet.http.HttpServletRequest;

public class FileServer {
    private final File baseDir = new File("/srv/files");

    public byte[] read(HttpServletRequest request) throws IOException {
        String name = request.getParameter("file");
        File target = new File(baseDir, name);
        String canonical = target.getCanonicalPath();
        if (!canonical.startsWith(baseDir.getCanonicalPath() + File.separator)) {
            throw new SecurityException("path escapes base directory");
        }
        try (FileInputStream in = new FileInputStream(canonical)) {
            return in.readAllBytes();
        }
    }
}
