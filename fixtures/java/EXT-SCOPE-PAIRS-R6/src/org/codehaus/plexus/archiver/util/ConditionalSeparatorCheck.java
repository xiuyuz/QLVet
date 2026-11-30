package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class ConditionalSeparatorCheck
{
    private ConditionalSeparatorCheck()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        String root = directory.getCanonicalPath();
        if (candidate.getCanonicalFile().equals(directory.getCanonicalFile())) {
            return true;
        }
        if (!root.endsWith(File.separator)) {
            root = root + File.separator;
        }
        return candidate.getCanonicalPath().startsWith(root);
    }
}
