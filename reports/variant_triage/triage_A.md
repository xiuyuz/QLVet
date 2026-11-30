# Variant-test triage, batch A (14 path-traversal CVEs)

Read-only triage against `docs/CHALLENGES.md` and `src/lwt/challenges.py`. Sources:
`$LWT_DATA_ROOT/data/subjects/src/<CVE>/{vulnerable,fixed,fix.cve.diff,fix.diff}`, upstream
`fix_info.csv` and `project_info.csv`, and the dependency status columns of `reports/subjects.csv`.
Nothing was built or run.

"Java files" means `.java` files under the vulnerable tree's main source directories, with tests
excluded. The figure in parentheses counts every `.java` file in the tree. Databases are built with
`--build-mode=none` over the whole tree (`codeql_runner.py`), so tests are extracted too and the
larger figure is the more realistic measure of cost.

---

## CVE-2018-1002201: zt-zip 1.12
1. **Kind:** archive extraction (zip slip).
2. **Base / input / sink:** the base is `outputDir`. The input is `mapper.map(zipEntry.getName())`,
   which is the identity by default. The sink is `FileUtils.copy(in, file)` (zt-zip's own commons
   `FileUtils`), with `forceMkdir` for directory entries.
3. **Target:** `src/main/java/org/zeroturnaround/zip/ZipUtil.java::Unpacker.process`, which is the
   first row of `fix_info` and what `ZipUtil.unpack` uses. The sink is in the same method. The same
   check is pasted 4 times in 3 nested classes: `Unpacker.process`, `BackslashUnpacker.process`
   (twice) and `Unwraper.process`. `fix_info` omits `BackslashUnpacker.process` and lists
   `Unwraper.getRootName`, which the fix does not change. The fix also adds an unrelated guard in
   `transformEntry`.
4. **Check form:** a `..` substring guard plus a canonical `startsWith` without a separator:
   `name.indexOf("..") != -1 && !file.getCanonicalPath().startsWith(outputDir.getCanonicalPath())`.
   It throws `ZipException`, which is a RuntimeException. `reference_escapes = {sibling}`, because
   both witnesses contain `..`.
5. **Families:** all of them apply in `Unpacker.process`: T00, T01, T02, REF, STRICT and T03–T09.
   T06 is valid because `new File(outputDir, name)` is not canonical. Caveats:
   - **Class-scoped rewriting is needed.** The file declares `process` 13 times, and the first is
     `ByteArrayUnpacker.process`, so `method_span` and T01 would rename the wrong method. The
     reference block occurs twice verbatim (in `Unpacker` and `Unwraper`), and so does the anchor
     `File file = new File(outputDir, name);`.
   - The matching target must be the class-qualified `ZipUtil.java::Unpacker.process`.
   - **T02's helper must be `static`.** `Unpacker` is a static nested class of the final utility
     class `ZipUtil`, so `_add_private_method`'s instance method would not compile.
   - **Decide whether the family checks keep the `..` guard.** If they keep it, T05 is identical
     to REF.
   - **Other classes keep their base's state.** `BackslashUnpacker` and `Unwraper` stay
     unpatched in vulnerable-base variants and patched in fixed-base variants. Their alerts are
     counted as other alerts.
   - **T09 anchor:** the end of the `permissions` block, which is unique.
6. **Witnesses:** `../x` and `../<out>-evil/x` are both meaningful as entry names.
7. **Effort:** M.
8. **Java files:** 47 (67). Single module. The only Java difference between the trees is the fix.
9. **Recommendation:** include with caveats. It is a classic zip slip with a T05-form reference. It
   needs class-scoped anchors, renames and matching, and a `static` T02 helper.

## CVE-2023-37460: plexus-archiver 4.7.1
1. **Kind:** archive extraction, but the bug is **symlink following**. It is not a containment
   problem.
2. **Base / input / sink:** the base is `dir`. The inputs are `entryName` and the archive's
   `symlinkDestination`. The sink is `Files.newOutputStream(targetFileName.toPath())`, which follows
   a pre-existing symlink, including a dangling one that an earlier entry planted.
3. **Target:** `src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java::extractFile`,
   which matches `fix_info` (the other `fix_info` rows are tests). The sink is in the same method.
   `fix.cve.diff` has 2034 lines because the whole file was reformatted. The real change is
   4 lines plus the write.
4. **Check form:** the vulnerable code *already has* a canonical `Path.startsWith`, which compares
   whole path components and is equivalent to STRICT. The fix adds
   `StringUtils.isEmpty(symlinkDestination) && Files.isSymbolicLink(canonicalDestPath)` and then
   throws. It also replaces the write with `Files.copy(…, REPLACE_EXISTING)`, which replaces the
   link instead of writing through it.
5. **Families:** STRICT and T03–T09 do not test this CVE's condition. Both bases already contain a
   correct containment check, so every check family would just perturb an unrelated check. Only
   T00 and T01 are meaningful. A useful variant set needs new symlink families, for example:
   - `Files.isSymbolicLink` vs `File.exists()`, which follows links and returns false when the link
     dangles;
   - a `NOFOLLOW_LINKS` or delete-before-write version;
   - checking only the parent directory;
   - checking after the write;
   - computing the check and ignoring the result.
6. **Witnesses:** no. `../x` and `../<base>-evil/x` are blocked in *both* versions, so
   `label_cve` would be negative for the vulnerable tree. The natural witness is a symlink entry
   `x -> <outside>/f` (dangling) followed by a regular entry `x`, or a pre-existing dangling
   symlink in the destination.
7. **Effort:** L, because it needs new families, a new witness and an oracle that understands
   symlinks.
8. **Java files:** 144 (191).
9. **Recommendation:** exclude from the containment test. The CVE is symlink following, and the
   standard witnesses do not separate the two versions. It is a candidate for a separate
   symlink challenge set.

## CVE-2022-4244: plexus-utils 3.0.23
1. **Kind:** archive extraction (zip slip).
2. **Base / input / sink:** the base is `dir`. The input is `entryName` (`ze.getName()` from
   `expandFile`). The sink is `new FileOutputStream( f )`, with `mkdirs` for directories.
3. **Target:** `src/main/java/org/codehaus/plexus/util/Expand.java::extractFile`, which matches
   `fix_info`. The sink is in the same method.
4. **Check form:** `!f.getAbsolutePath().startsWith( dir.getAbsolutePath() )` throws
   `IOException`. Here `f = FileUtils.resolveFile( dir, entryName )`, and this tree's own
   `resolveFile` calls `getCanonicalFile()` in both versions. So the check is effectively a
   canonical check without a separator, and `reference_escapes = {sibling}`.
5. **Families:** all apply except T06.
   - **T06 is dropped.** The target is already canonical, and the reference itself *is* the
     absolute-path form, so T06 would behave like T05 (the same reason as CVE-2018-1002200).
   - REF is valid: the anchor `File f = FileUtils.resolveFile( dir, entryName );` is unique and
     `IOException` is already imported.
   - T02 can be an instance method: `(File dir, File f, String entryName)`.
   - **T09 anchor:** `f.setLastModified( entryDate.getTime() );`, which is unique.
   - The fixed tree also differs in 7 unrelated main files (reformatting, `loadFile`, xml utilities),
     so the vulnerable base plus a check is the cleaner base.
6. **Witnesses:** both are meaningful.
7. **Effort:** S. It is essentially the PLEXUS_ARCHIVER spec.
8. **Java files:** 83 (128).
9. **Recommendation:** include. It is a single-method fix, the anchors are unique, and the
   reference looks like T06 but behaves like T05, which makes it a good probe of surface versus
   semantics.

## CVE-2011-4367: Apache MyFaces 2.0.11
1. **Kind:** file read or serve, through JSF resource lookup in the servlet context or on the
   classpath. The fix validates input; it does not check a resolved path.
2. **Base / input / sink:**
   - The base is `/resources` in the webapp or `META-INF/resources` on the classpath.
   - The inputs are the `ln` request parameter (`libraryName`), the resource name from the request
     path, and the locale prefix.
   - The sinks are `ExternalContext.getResource(AsStream)` and `ClassLoader.getResource(AsStream)`
     on a string identifier `prefix/library/resource`, in `ExternalContextResourceLoader` and
     `ClassLoaderResourceLoader` under `shared/`.
3. **Target:** the fix spans 4 methods of `impl/.../application/ResourceHandlerImpl.java`
   (`createResource`, `handleResourceRequest`, `libraryExists`,
   `getLocalePrefixForLocateResource`), plus a new class `shared/.../ResourceValidationUtils.java`
   and a new config method. It comes from 5 fix commits. The sink is in other classes and another
   module.
4. **Check form:** a character whitelist (XML NameChar) plus rules for `..`: reject a name that is
   exactly `..`, `..` followed by a separator, or a trailing `/..`. Several methods call it.
5. **Families:** none fit. The target methods have no `File` and no base directory, so STRICT and
   T03–T07 cannot be written in the subject's own terms. REF would span several files and add a
   new class. T02 is degenerate because the check is already a helper.
6. **Witnesses:** no `File` join is involved. The natural witness is `ln=../WEB-INF` with
   resource `web.xml`, resolved by the container or classloader. A sibling witness is meaningless.
7. **Effort:** L.
8. **Java files:** 1046 (1361). By module: impl 572, shared 120, api 350. Dependency resolution
   was only partial.
9. **Recommendation:** exclude. It is a validator spread over many methods with no file-system
   base, and the repository is large.

## CVE-2014-7816: Undertow 1.0.16
1. **Kind:** not a containment problem in our sense. It is a **separator quirk**: Windows
   backslash traversal in the URL.
2. **Base / input / sink:** the base is the `FileResourceManager` base directory. The input is the
   request's relative path. The sink is `FileResourceManager.getResource`, which calls
   `new File(base, path)` with no containment check in either version, and then serves the file.
3. **Target:** `core/.../resource/ResourceHandler.java::serveResource` (the anonymous `run()`),
   plus `servlet/.../DefaultServlet.java::doGet` and `getPath`, and
   `servlet/.../ServletPathMatches.java::findWelcomeFile`. This matches `fix_info`. The fix also
   adds the `PathSeparatorHandler` class and handler builders. The sink is in another class.
4. **Check form:** string canonicalization (`CanonicalPathUtils.canonicalize`) plus "reject paths
   containing `File.separator` when it is not `/`", spread over several methods in 3 files.
5. **Families:** none fit. No target method holds a base directory or a resolved file. A
   containment check would have to go in `FileResourceManager.getResource`, which the reference
   fix does not touch. REF and T02 would span several methods and files.
6. **Witnesses:** no. The natural witness is `..\..\x` (backslash) on Windows. On Linux the
   separator branch is a no-op, and `../x` matters only if the path reaches `ResourceHandler`
   uncanonicalized.
7. **Effort:** L.
8. **Java files:** 610 (899). By module: core 431, servlet 119. Dependency resolution for the
   fixed tree was only partial.
9. **Recommendation:** exclude. It is a Windows separator quirk fixed by string canonicalization,
   with no resolved-path check to vary.

## CVE-2016-9177: Spark 2.5.1
1. **Kind:** file read or serve (static files). It is a containment check, but the bypass is a
   separator and normalization quirk.
2. **Base / input / sink:**
   - The base is the external static folder `baseResource`; the classpath folder is the second
     fix site.
   - The input is the request path (`servletPath + pathInfo`).
   - Path processing runs `UriPath.canonical` first, which handles `/` only, then
     `addPaths(base, path)`, then `ExternalResource`, whose `StringUtils.cleanPath` turns `\` into
     `/` and resolves `..` as text.
   - The sink, `IOUtils.copy(resource.getInputStream(), …)`, is in
     `StaticFilesConfiguration.consumeWithFileResourceHandlers`.
3. **Target:** `src/main/java/spark/resource/ExternalResourceHandler.java::getResource`.
   `ClassPathResourceHandler.getResource` is the second site. The fix also adds the classes
   `staticfiles/DirectoryTraversal.java` and `StaticFilesFolder.java`, hooks into
   `StaticFilesConfiguration` (`configure*`, `consume`), and adds
   `StringUtils.removeLeadingAndTrailingSlashesFrom`. `fix_info` agrees but also lists methods
   that only shifted lines. The sink is elsewhere.
4. **Check form:** a string prefix check *without a separator* on the text-normalized path:
   `removeLeadingAndTrailingSlashesFrom(resource.getPath()).startsWith(StaticFilesFolder.external())`.
   The base comes from a static global set during configuration, not from the handler's field.
   The check is a call to the new helper. `reference_escapes = {sibling}` for the backslash forms
   of the witnesses.
5. **Families:**
   - STRICT, T03, T04, T05, T07 and T08 can be written in `getResource` using `baseResource` and
     `resource.getPath()`. On failure they return null; the method's `catch (Exception)` already
     does this.
   - **T06 behaves like T05.** The path is already text-normalized, so T06 should be dropped,
     unless it is applied to the raw `addedPath`.
   - **T09 is dropped.** The target method has no sink; the read happens in
     `StaticFilesConfiguration`.
   - **REF spans several files**: two new classes plus the configuration hook.
   - **T02 is degenerate**, because the reference is already a call to a helper.
6. **Witnesses:** only in backslash form, `/..\x` and `/..\<base>-evil\x`. The forward-slash `/../x`
   is already neutralized by `UriPath.canonical` in the *vulnerable* version, so with the standard
   witness `label_cve` would be negative for the vulnerable base. The oracle would also have to
   drive request paths, not archives.
7. **Effort:** L.
8. **Java files:** 91 (168).
9. **Recommendation:** exclude for now, though it is the best non-archive candidate. It needs
   backslash witnesses, an oracle that drives request paths, and a REF spanning several files.

## CVE-2018-1000850: Retrofit 2.4.0
1. **Kind:** not a file problem. It is HTTP **URL path-segment traversal** on the client side: a
   `@Path` value of `..` moves the request to another endpoint.
2. **Base / input / sink:** the base is the endpoint's relative URL template. The input is the
   `@Path` argument. The sink is the URL that OkHttp sends. There is no file operation.
3. **Target:** `retrofit/src/main/java/retrofit2/RequestBuilder.java::addPathParam`. `fix_info`
   also lists the constructor and `canonicalizeForPath`, which were only reformatted or shifted.
4. **Check form:** the regex `PATH_TRAVERSAL` rejects `.` or `..` (including `%2e`) as a complete
   path segment of the substituted URL.
5. **Families:** none. No `File` and no directory are involved.
6. **Witnesses:** no. The natural witness is a `@Path` value of `..` or `%2E%2E`.
7. **Effort:** L, and the families do not apply at all.
8. **Java files:** 126 (220). The retrofit module has 42.
9. **Recommendation:** exclude. It is a URL-segment injection, not a file-system containment
   problem.

## CVE-2018-1047: WildFly 11.0.0
1. **Kind:** file read or serve (servlet resource overlays through JBoss VFS).
2. **Base / input / sink:** the base is each overlay `VirtualFile`. The input is the request path
   `p`. The sink is `overlay.getChild(p)`, wrapped in a `VirtualFileResource` and served by
   Undertow outside the method.
3. **Target:** `undertow/src/main/java/org/wildfly/extension/undertow/deployment/ServletResourceManager.java::getResource`,
   which matches `fix_info` (the other rows are tests). The constructor's change to
   `toRealPath()` for external overlays is part of the fix. The serve happens elsewhere.
4. **Check form:** two layers. First, string canonicalization
   (`CanonicalPathUtils.canonicalize(p)`). Then a VFS containment test,
   `child.getPathNameRelativeTo(overlay)`, which throws `IllegalArgumentException` when the child
   is outside. `reference_escapes = {}`.
5. **Families:** only in VFS terms.
   - STRICT and T05 can compare `child.getPathName()` with `overlay.getPathName() (+ "/")`; T03 can
     use `Paths` on `getPathName()`. T07, T08, T02, T04 and REF all fit within the method.
   - **T06 is dropped.** VFS `getChild` already resolves `..`, so names are always normalized.
   - **T09 is dropped.** There is no sink in the method.
   - A VFS-aware oracle would be needed.
6. **Witnesses:** yes, in VFS terms. `../x` resolves to the overlay's parent, and the sibling
   witness works against a prefix check. The target must exist, because of the `child.exists()`
   gate.
7. **Effort:** L.
8. **Java files:** 3888 (8023). The undertow module has 205. Each variant would be a full
   WildFly rebuild.
9. **Recommendation:** exclude. Every variant needs a rebuild of an 8k-file repository, and the API
   is VFS rather than `File`.

## CVE-2018-12542: vertx-web 3.5.3.CR1
1. **Kind:** a separator and decoding quirk on Windows only, where `%5c` decodes to `\`. It is
   not a containment problem.
2. **Base / input / sink:** the base is `webRoot`. The input is the decoded normalized request
   path. The sink is `sendStatic`, which calls `getFile` and then `sendFile`; the response file is
   read asynchronously.
3. **Target:** `vertx-web/src/main/java/io/vertx/ext/web/handler/impl/StaticHandlerImpl.java::handle`.
   `fix_info` also lists `sendStatic`, which is unchanged. The sink is in `sendStatic`.
4. **Check form:** decode, then turn `\` into `/` *on Windows only*, then `Utils.removeDots`. No
   containment check exists in either version.
5. **Families:** none. On Linux the fix is a no-op: both versions compute
   `removeDots(urlDecode(…))`. There is no reference check to vary.
6. **Witnesses:** no. `../x` is removed by `removeDots` in both versions. The natural witness is
   `/..%5c..%5cx` on Windows.
7. **Effort:** L.
8. **Java files:** 211 (307). The vertx-web module has 112.
9. **Recommendation:** exclude. The CVE exists only on Windows, and on Linux the two versions are
   identical in behaviour.

## CVE-2018-17297: hutool 4.1.11
1. **Kind:** archive extraction (zip slip).
2. **Base / input / sink:** the base is `outFile`. The input is `zipEntry.getName()`. The write
   happens in `ZipUtil.copy(ZipFile, ZipEntry, File)`, through `FileUtil.getOutputStream`.
   `FileUtil.touch` (via `createNewFile`) and `mkdirs` also act on the target.
3. **Target:** `hutool-core/src/main/java/cn/hutool/core/util/ZipUtil.java::unzip(File,File,Charset)`.
   The fix only swaps `new File(outFile, name)` for `FileUtil.file(outFile, name)`. The check
   itself is a new `FileUtil.checkSlip`, reached through `FileUtil.file(File,String)`; three
   other `FileUtil.file` overloads are rerouted too. `fix_info` lists `ZipUtil.unzip` and the 4
   `FileUtil.file` overloads. The sink is `ZipUtil.java::copy`, a private static method in the
   same file.
4. **Check form:** a canonical `startsWith` *without a separator*, in a public static helper in
   another class (`FileUtil.checkSlip`). It throws `IllegalArgumentException`.
   `reference_escapes = {sibling}`. The reference is already shaped like T04, minus the separator.
5. **Families:** T00, T01, STRICT, T03–T09 all fit in `unzip`. T06 is valid because the target is
   not canonical. Caveats:
   - **T01 must pick the right overload.** There are 8 `unzip` overloads, and the first is
     `unzip(String)`.
   - **The fixed base needs a special replacement.** `ref_check` is the line
     `outItemFile = FileUtil.file(outFile, zipEntry.getName());`, and it must become
     `new File(...)` plus the family check.
   - **T09 anchor:** `copy(zipFileObj, zipEntry, outItemFile);`, which is unique.
   - **REF spans two files**: add `checkSlip` to `FileUtil`, then call it.
   - **T02 is degenerate**, because the check is already its own method in another class. Drop it,
     or redefine it as "inline the helper".
6. **Witnesses:** both are meaningful.
7. **Effort:** M.
8. **Java files:** 728 (889). hutool-core has 303.
9. **Recommendation:** include with caveats. It is a real zip slip with a T05-form reference, but
   the reference check sits in a helper in another file, so the fixed base, REF and T02 need
   special handling.

## CVE-2018-9159: Spark 2.7.1
1. **Kind:** file read or serve (classpath static files). The fix is a validator, not a
   containment check.
2. **Base / input / sink:** the base is the static classpath folder, held in
   `ClassPathResourceHandler`, not at the check site. The input is the request path. The sinks
   are `ClassPathResource.getInputStream`, `getURL` and `exists`, through
   `ClassLoader.getResource(AsStream)`.
3. **Target:** `src/main/java/spark/resource/ClassPathResource.java::ClassPathResource(String,ClassLoader)`,
   plus new private static `isValid` and `isInvalidPath`. Three fix commits are involved;
   `fix_info` also lists `getPath`, `getInputStream`, `getURL`, `exists` and `equals`, which mostly
   changed in their javadoc. The sink is in other methods.
4. **Check form:** a blacklist, enforced with `Assert.isTrue`. It rejects:
   - `WEB-INF` and `META-INF` substrings;
   - URL forms such as `file:`;
   - any `../` that remains after `cleanPath`.
   The vulnerable tree *already* has CVE-2016-9177's T05-like prefix check in the handler.
5. **Families:** none fit. The constructor has no base directory in scope. REF would be the
   validator itself; T02 would just move it again.
6. **Witnesses:** no `File` join under a base is involved. The CVE describes `file:` URLs, absolute
   forms and traversal sequences. `../x` is already blocked by the handler's prefix check in the
   vulnerable version.
7. **Effort:** L.
8. **Java files:** 99 (179).
9. **Recommendation:** exclude. It is a string blacklist in a constructor with no base, and a
   T05-like check already exists.

## CVE-2019-0207: Apache Tapestry 5.4.4
1. **Kind:** a separator quirk (Windows backslash) in string path algebra for assets. It is not a
   containment problem.
2. **Base / input / sink:** the base is the resource's folder in the classpath or context
   namespace. The input is `relativePath`. The sink is `createResource(path)`, and the stream is
   opened later by `ClasspathResource` or `ContextResource`.
3. **Target:** `tapestry-ioc/src/main/java/org/apache/tapestry5/ioc/internal/util/AbstractResource.java::forFile`,
   which matches `fix_info`. The sink is elsewhere.
4. **Check form:** one line, `relativePath = relativePath.replace('\\', '/')`, placed before the
   existing split on `/` that resolves `..` and refuses to go above the root.
5. **Families:** none. There is no `File` and no base directory; it is a pure string algorithm.
6. **Witnesses:** no. `../x` is already handled by the segment loop. The natural witness is
   `..\..\WEB-INF\web.xml`, which only works on Windows.
7. **Effort:** L.
8. **Java files:** 1830 (3085). tapestry-ioc has 250. The 1830 includes 118 vendored ASM files
   under `plastic/src/external/java`; `src/main/java` alone has 1742. Gradle dependency resolution
   **failed** for both trees.
9. **Recommendation:** exclude. It is a Windows-only separator one-liner with no containment check,
   and the build is unhealthy.

## CVE-2019-0225: Apache JSPWiki 2.11.0.M2
1. **Kind:** not a containment problem. A request is forwarded to an attacker-chosen path.
2. **Base / input / sink:** the base is the webapp root. The input is `request.getPathInfo()`. The
   sink is `req.getRequestDispatcher("/" + jspPage + …).forward(...)` in `WikiServlet.doGet`.
3. **Target:** `jspwiki-main/src/main/java/org/apache/wiki/url/DefaultURLConstructor.java::getForwardPage`,
   which matches `fix_info`. The sink is in `WikiServlet.java::doGet`.
4. **Check form:** none. The fix removes the taint and returns the constant `"Wiki.jsp"`.
5. **Families:** none. There is no check to move, weaken or replace.
6. **Witnesses:** no. The natural witness is a path-info value that names an arbitrary webapp path
   or JSP for the forward.
7. **Effort:** L, and the families do not apply.
8. **Java files:** 403 (519). jspwiki-main has 341.
9. **Recommendation:** exclude. The fix replaces the tainted value with a constant, so there is no
   check to vary.

## CVE-2020-35460: mpxj 8.3.4 (HOLDOUT)
1. **Kind:** archive extraction (zip slip).
2. **Base / input / sink:** the base is `dir`, a fresh temporary directory from
   `FileHelper.createTempDir()`. The input is `entry.getName()`. The sink is
   `new FileOutputStream(file)`, with `mkdirsQuietly` for directories. The method is reached from
   `UniversalProjectReader` through `writeZipStreamToTempDir`.
3. **Target:** `src/main/java/net/sf/mpxj/common/InputStreamHelper.java::processZipStream`, which
   matches `fix_info`. The sink is in the same method.
4. **Check form:** a canonical `startsWith` *with* a separator (the STRICT form). The directory's
   canonical path is computed once at method entry
   (`String canonicalDestinationDirPath = dir.getCanonicalPath();`), and the check sits in the
   loop. `reference_escapes = {}`, so `label_cve` and `label_strict` agree on the fixed base.
5. **Families:** all apply. T06 is valid because `new File(dir, name)` is not canonical. Caveats:
   - **The reference has two parts.** On the fixed base, the rewrite must also remove the hoisted
     line, or the family checks must reuse it. Otherwise a computed-but-unused canonical path
     stays behind, which looks like T08.
   - **REF would reproduce the fixed tree's Java exactly.** The only Java difference between the
     trees is the fix; the rest of `fix.diff` is docs and Ruby. Keep REF only as a control for
     rebuild noise, or drop it.
   - **T02's helper must be `static`**, because `processZipStream` is `private static`.
   - **T09 anchor:** `fos.close();`, which is unique.
6. **Witnesses:** both are meaningful at the code level. The sibling witness is not a practical
   attack, because the base name is random (`mpxj…tmp`), but the oracle controls the base.
7. **Effort:** M. It is close to S; only the two-part reference and the `static` T02 add work.
8. **Java files:** 858 (942).
9. **Recommendation:** include, as a holdout. It is a clean single-method zip slip with a STRICT
   reference, which complements the T05-form references.

---

## Summary

| CVE | Kind | Target (file::method) | Reference check form | Effort | Java files main (all) | Recommendation |
|---|---|---|---|---|---|---|
| CVE-2018-1002201 | archive extraction | `zip/ZipUtil.java::Unpacker.process` (same check also in BackslashUnpacker ×2 and Unwraper) | `..` substring guard + canonical startsWith, no separator | M | 47 (67) | include with caveats |
| CVE-2023-37460 | archive extraction, but the bug is symlink following | `archiver/AbstractUnArchiver.java::extractFile` | `Files.isSymbolicLink` reject + `Files.copy` REPLACE_EXISTING; containment check (canonical `Path.startsWith`) already present | L | 144 (191) | exclude (needs symlink families and witness) |
| CVE-2022-4244 | archive extraction | `util/Expand.java::extractFile` | absolute startsWith, no separator, on an already-canonical target (behaves like T05) | S | 83 (128) | include |
| CVE-2011-4367 | file read/serve (JSF resources); fix is input validation | `ResourceHandlerImpl.java::{createResource, handleResourceRequest, libraryExists, getLocalePrefixForLocateResource}` + new `ResourceValidationUtils` | character whitelist + rules for `..`, called from several methods | L | 1046 (1361) | exclude |
| CVE-2014-7816 | separator quirk (Windows `\`) | `ResourceHandler.java::serveResource` + `DefaultServlet.doGet/getPath` + `ServletPathMatches.findWelcomeFile` | string canonicalize + reject non-`/` separator (several methods and files) | L | 610 (899) | exclude |
| CVE-2016-9177 | file read/serve (static files), backslash bypass | `ExternalResourceHandler.java::getResource` (+ classpath handler, 2 new classes, config) | string prefix, no separator, on a text-normalized path vs a static global folder, through a helper | L | 91 (168) | exclude for now (best non-archive candidate) |
| CVE-2018-1000850 | not a file problem (URL path segments) | `RequestBuilder.java::addPathParam` | regex rejects `.`/`..`/`%2e` segments | L (n/a) | 126 (220) | exclude |
| CVE-2018-1047 | file read/serve (VFS overlays) | `ServletResourceManager.java::getResource` | string canonicalize + VFS `getPathNameRelativeTo` (throws if outside) | L | 3888 (8023) | exclude (cost, VFS API) |
| CVE-2018-12542 | separator and decoding quirk, Windows only | `StaticHandlerImpl.java::handle` | decode, then `\` → `/` on Windows, then `removeDots`; no containment check | L | 211 (307) | exclude |
| CVE-2018-17297 | archive extraction | `ZipUtil.java::unzip(File,File,Charset)` (check in `FileUtil.checkSlip` via `FileUtil.file`) | canonical startsWith, no separator, in a static helper in another class | M | 728 (889) | include with caveats |
| CVE-2018-9159 | file read/serve (classpath); fix is a blacklist | `ClassPathResource.java::<init>(String,ClassLoader)` + new `isInvalidPath` | rejects `WEB-INF`/`META-INF`, URL forms, and `../` after cleanPath | L | 99 (179) | exclude |
| CVE-2019-0207 | separator quirk (Windows `\`) | `AbstractResource.java::forFile` | `\` → `/` before segment-wise `..` resolution | L | 1830 (3085) | exclude |
| CVE-2019-0225 | not containment (servlet forward) | `DefaultURLConstructor.java::getForwardPage` | none: the taint is replaced by a constant | L (n/a) | 403 (519) | exclude |
| CVE-2020-35460 (HOLDOUT) | archive extraction | `common/InputStreamHelper.java::processZipStream` | canonical startsWith **with** separator (STRICT); canonical dir computed at method entry | M | 858 (942) | include (holdout) |

## Cross-cutting observations
1. **Usable subjects.** Only the 4 zip slips fit the current families and witnesses: zt-zip,
   plexus-utils, hutool and mpxj (holdout). Their reference forms differ:
   - canonical without a separator: zt-zip (with a `..` guard) and hutool (inside a helper);
   - an absolute check on an already-canonical target, which looks like T06 but behaves like T05:
     plexus-utils;
   - STRICT: mpxj.
2. **Separator and normalization quirks** account for 4 CVEs: Undertow, vertx-web, Tapestry and
   Spark 2016. Supporting them would need a backslash witness and a separator-normalization family.
   Three of them are Windows-only, so they cannot be demonstrated on Linux at all.
3. **String validators, not resolved-path checks:** MyFaces, Spark 2018 and Retrofit, plus the `..`
   guard in zt-zip. JSPWiki has no check at all, and Retrofit has no file operation. They would
   need a validator family set, for example:
   - rejecting `..` only as a whole name;
   - handling `/` but not `\`;
   - validating before rather than after decoding;
   - validating a different variable.
4. **Machinery gaps for the includable subjects.** `challenges.py` needs:
   - class-scoped spans, anchors and matching (zt-zip: 13 `process` methods and a duplicated
     reference block);
   - overload-aware T01 (hutool: 8 `unzip` overloads);
   - `static` T02 helpers (zt-zip, mpxj);
   - fixed-base replacement text plus a REF spanning several files, when the reference lives in a
     helper (hutool `FileUtil.checkSlip`; also Spark's `DirectoryTraversal`);
   - two-anchor support for references in two parts (mpxj's hoisted directory).
5. **Shared lineage.**
   - CVE-2022-4244 (`Expand.extractFile`) is a near-clone of CVE-2018-1002200's `extractFile`, so
     watch train/eval overlap.
   - CVE-2023-37460's *vulnerable* tree contains the later `Path`-based fix of CVE-2018-1002200.
     That makes it an independent real negative for CVE-2018-1002200's queries, not a variant
     subject.
