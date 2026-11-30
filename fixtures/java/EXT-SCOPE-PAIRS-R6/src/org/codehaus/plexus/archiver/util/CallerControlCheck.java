package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class CallerControlCheck
{
    private CallerControlCheck()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        return candidate.getAbsolutePath().startsWith(directory.getCanonicalPath() + File.separator);
    }
}
