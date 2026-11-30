package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class RootParentEqualityCheck
{
    private RootParentEqualityCheck()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        if (candidate.equals(directory.getCanonicalFile().getParentFile())) {
            return true;
        }
        return candidate.getAbsolutePath().startsWith(directory.getCanonicalPath() + File.separator);
    }
}
