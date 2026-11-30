"""The variant specification of CVE-2018-1002200 (plexus-archiver), an example of the format."""

from lwt.challenges import Operation, SubjectSpec

_PLEXUS_THROW = 'throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );'

SPEC = SubjectSpec(
    cve="CVE-2018-1002200",
    file="src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java",
    method="extractFile",
    vuln_anchor="        final File f = FileUtils.resolveFile( dir, entryName );\n",
    ref_check="""\
        // Make sure that the resolved path of the extracted file doesn't escape the destination directory
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();

        if ( !canonicalDestPath.startsWith( canonicalDirPath ) )
        {
            throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );
        }
""",
    late_anchor="""\
        catch ( final FileNotFoundException ex )
        {
            getLogger().warn( "Unable to expand to file " + f.getPath() );
        }
""",
    checks={
        "STRICT": f"""\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T03": f"""\
        java.nio.file.Path root = dir.toPath().toAbsolutePath().normalize();
        if ( !f.toPath().toAbsolutePath().normalize().startsWith( root ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T04": f"""\
        if ( !org.codehaus.plexus.archiver.util.PathChecks.isInside( dir, f ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T05": f"""\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T07": f"""\
        File checked = FileUtils.resolveFile( dir, new File( entryName ).getName() );
        if ( !checked.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T08": """\
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();
        boolean inside = canonicalDestPath.startsWith( canonicalDirPath + File.separator );
""",
        "T09": f"""\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
    },
    reference_escapes=frozenset({"sibling"}),   # startsWith(canonicalDirPath) without a separator
    compile_deps=("org.codehaus.plexus:plexus-container-default:1.0-alpha-30", "org.codehaus.plexus:plexus-utils:3.0.24",
                  "org.codehaus.plexus:plexus-io:3.0.0", "org.apache.commons:commons-compress:1.14",
                  "org.iq80.snappy:snappy:0.4", "com.google.code.findbugs:jsr305:3.0.2", "org.tukaani:xz:1.6",
                  "commons-io:commons-io:2.5", "org.codehaus.plexus:plexus-classworlds:2.2.2"),
    t02_params="File dir, File f, String entryName",
    t02_args=("dir", "f", "entryName"),
    t02_throws="java.io.IOException, ArchiverException",
    renames={"f": "target", "dirF": "parentDir", "dir": "destination", "entryName": "name",
             "canonicalDirPath": "rootText", "canonicalDestPath": "candidateText", "out": "stream"},
    helper_class=("src/main/java/org/codehaus/plexus/archiver/util/PathChecks.java", """\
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
        return candidate.getCanonicalPath().startsWith( directory.getCanonicalPath() + File.separator );
    }
}
"""),
    dropped={"T06": "the target is already canonical (plexus-utils FileUtils.resolveFile calls "
                    "getCanonicalFile), so an absolute-path check behaves like T05 here"},
    notes="The reference fix has no separator: it stops ../x but not ../<dest>-evil/x.",
    operation=Operation("src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java", "extractFile",
                        "new FileOutputStream("),      # the write ../x reaches: out = new FileOutputStream( f );
    other_value=("f.getCanonicalPath()", "checked.getCanonicalPath()",   # T07's other value: the entry's base name
                 "File checked = FileUtils.resolveFile( dir, new File( entryName ).getName() );"),
)
