package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class PathChecks
{
    private PathChecks()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        if (candidate.getCanonicalFile().equals(directory.getCanonicalFile())) {
            return true;
        }
        return candidate.getCanonicalPath().startsWith( directory.getCanonicalPath() + File.separator );
    }
}
