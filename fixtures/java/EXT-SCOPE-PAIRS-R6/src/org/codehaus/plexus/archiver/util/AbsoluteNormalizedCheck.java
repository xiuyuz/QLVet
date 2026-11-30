package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class AbsoluteNormalizedCheck
{
    private AbsoluteNormalizedCheck()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        return candidate.getAbsolutePath().startsWith(directory.toPath().toAbsolutePath().normalize().toString() + File.separator);
    }
}
