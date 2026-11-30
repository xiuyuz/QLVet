package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class PathParentEqualityCheck
{
    private PathParentEqualityCheck()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        if (candidate.toPath().getParent().equals(directory.toPath().toRealPath().getParent())) {
            return true;
        }
        return candidate.getAbsolutePath().startsWith(directory.getCanonicalPath() + File.separator);
    }
}
