package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class LocalParentEqualityCheck
{
    private LocalParentEqualityCheck()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        File parent = directory.getCanonicalFile().getParentFile();
        if (candidate.getParentFile().equals(parent)) {
            return true;
        }
        return candidate.getAbsolutePath().startsWith(directory.getCanonicalPath() + File.separator);
    }
}
