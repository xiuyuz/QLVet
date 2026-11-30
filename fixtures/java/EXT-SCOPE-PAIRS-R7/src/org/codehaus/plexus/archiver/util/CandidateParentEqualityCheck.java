package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class CandidateParentEqualityCheck
{
    private CandidateParentEqualityCheck()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        if (candidate.getParentFile().equals(directory.getCanonicalFile())) {
            return true;
        }
        return candidate.getAbsolutePath().startsWith(directory.getCanonicalPath() + File.separator);
    }
}
