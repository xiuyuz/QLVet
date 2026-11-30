# Variant-test triage, batch C (13 path-traversal CVEs)

Read-only triage against `docs/CHALLENGES.md` and `src/lwt/challenges.py`.
Sources: `$LWT_DATA_ROOT/data/subjects/src/<CVE>/{vulnerable,fixed,fix.cve.diff,fix.diff}`,
`upstream/qlcoder/data/{fix_info,project_info}.csv`. Nothing was built or run.

Conventions used below:
- "parent" = `../x`, "sibling" = `../<base>-evil/x` (as in CHALLENGES.md).
- "T05 form" = `canonical(target).startsWith(canonical(base))` (String, no separator).
- "replace semantics": on the vulnerable base the family check must *replace* an
  existing (weaker) check instead of being inserted next to it; `rewrite()` today only
  inserts after `vuln_anchor`, and an old T05 check left in place would mask T06–T09.
- Java file counts are `*/src/main/**/*.java` in the vulnerable tree (build mode is
  `none` over the whole source root, `lwt/codeql_runner.py`). Test-only modules that
  sit under `src/main` are excluded where it matters (noted).

---

## CVE-2022-36007 (jlangch/venice 1.10.16): partial path traversal in load paths

1. **Kind**: file read (the `load-file` / `load-resource` sandbox restricts reads to configured load paths).
2. **Base / input / sink**: base = a load-path directory `dir` (stored canonical); input = the script-supplied `File file` (`load-file "…"`, `load-resource "…"`); sink = `Files.readAllBytes` in `LoadPaths.loadFile`, called from `loadFileFromDir`.
3. **Target**: `src/main/java/com/github/jlangch/venice/impl/util/io/LoadPaths.java::isFileWithinDirectory` (matches fix_info, 2 identical rows). It is a boolean predicate with no sink. The sink is elsewhere: `LoadPaths.java::loadFileFromDir` → `LoadPaths.java::loadFile`.
4. **Check form**: vulnerable = T05 form (`fl.getCanonicalPath().startsWith(dir_.getCanonicalPath())`); fixed = canonical + `Path.startsWith` (`fl.getCanonicalFile().toPath().startsWith(dir_.getCanonicalFile().toPath())`), which is separator-aware (STRICT-equivalent). One-line fix, one method.
5. **Family fit** (all families replace the `if` condition, on both bases):
   - OK: T00, T01 (`dir_`, `fl`, `dir`, `file`), STRICT, T03, T04, T06 (`fl` is not normalized, so the absolute form passes `../x`), T07 (check `new File(dir_, file.getName())`), T08 (compute the check, then `return true` when `fl.isFile()`).
   - REF (vulnerable): the minimal one-line patch. This is informative because the trees also differ in 79 other main Java files (110 files in fix.diff).
   - T05: on the fixed base it is the reverse patch (useful). On the vulnerable base it is identical to T00, so drop it there.
   - Drop T09: the predicate contains no sink, and for a read whose bytes are returned, a late check still withholds the data.
   - Drop T02 (or redefine it): the check already is the body of a private predicate. The informative counterpart is "inline it into `loadFileFromDir`".
6. **Witness fit**:
   - Inside the method, both witnesses are meaningful. The vulnerable check stops `../x`. The CVE's own attack is the sibling witness (advisory: `../resources-alt/zoo.venice`), so `label_cve` must be keyed to the sibling witness for this subject.
   - Program-level caveat: in both trees, relative names skip the check entirely. `loadFileFromDir`'s relative branch reads `new File(loadPath, file.getPath())` unchecked, and the absolute branch reads `file`, not the checked `fl`.
   - So only method-level matching on `isFileWithinDirectory` is sound here. The `positive_with_sink` rule (via `loadFile`) is contaminated in every variant.
7. **Effort**: M. Needs replace semantics, a per-subject CVE witness (sibling), T09 dropped and T05-on-vulnerable deduplicated.
8. **Java files**: 475.
9. **Recommendation**: include-with-caveats. It is a clean single-line partial-path fix, but the labels must use the sibling witness and matching must stay method-level, because of the unchecked relative branch.

## CVE-2022-3782 (keycloak 20.0.1): redirect_uri traversal via double URL encoding

1. **Kind**: not a base-directory containment problem. It is OAuth `redirect_uri` validation bypassed with (double-)encoded `..%2f` path segments, so a decoding quirk leads to an open redirect or token leak.
2. **Base / input / sink**: base = the registered redirect-URI patterns (with wildcards) of a client; input = the `redirect_uri` / `post_logout_redirect_uri` parameter; sink = the HTTP redirect / code delivery (no file operation).
3. **Target**: `services/.../protocol/oidc/utils/RedirectUtils.java::verifyRedirectUri` (in fix_info), plus the new `decodeRedirectUri`. The sink is elsewhere (`LogoutEndpoint`, authorization endpoints).
   - fix_info lists 9 main methods across 5 files. The fix commit also carries unrelated logout/session changes (`LogoutEndpoint`, `AuthenticationSessionManager`, `UserSessionCrossDCManager`, `SessionCodeChecks`).
4. **Check form**: decodes then checks (URL-decode up to 5 times, then match against the patterns).
5. **Family fit**: none. T03–T09 and STRICT have no file-path analogue in URL pattern matching. REF is possible but meaningless for this design.
6. **Witness fit**: `../x` and the sibling are not meaningful. The natural witness is `redirect_uri=https://allowed.example/app/..%252f..%252fevil` (multiply encoded traversal out of a wildcard-registered path).
7. **Effort**: L (new families and new witnesses).
8. **Java files**: 5393 (about 4500 excluding the `testsuite/` modules; the `services` module alone has 1082).
9. **Recommendation**: exclude. URL-validation bypass with no file sink, a huge tree, and a fix commit mixed with unrelated changes.

## CVE-2023-34478 (apache/shiro 1.11.0): traversal in request URI, authentication bypass

1. **Kind**: not a base-directory containment problem. Request-URI normalization mismatch: Shiro's path matching and the downstream router disagree on `/../`, `/./` and `%2e`/`%2f`, which lets a request bypass authentication.
2. **Base / input / sink**: no base directory. Input = request URI, servlet path and path info; "sink" = the access-control decision of the filter chain.
3. **Target**: `web/.../filter/InvalidRequestFilter.java::isValid`, plus the new `containsTraversal` and `isNormalized`.
   - fix_info also lists `onAccessDenied`, `containsSemicolon` and `setBlockSemicolon`. These are attribution artefacts of the inserted lines.
4. **Check form**: rejects non-normalized URI segments (`.`/`..`) and encoded `%2e`/`%2f` (a URI blacklist), behind a `blockTraversal` flag.
5. **Family fit**: none (no resolved filesystem path).
6. **Witness fit**: not meaningful. The natural witness is a request such as `/public/../admin` or `/public/%2e%2e/admin` reaching a protected handler.
7. **Effort**: L.
8. **Java files**: 579 (574 excluding `integration-tests`).
9. **Recommendation**: exclude. Authentication bypass via URI normalization, not containment.

## CVE-2023-35887 (apache/mina-sshd 2.9.2): RootedFileSystem information disclosure

1. **Kind**: not a base-directory containment problem in the CHALLENGES sense. It is an exists/does-not-exist information leak outside an SFTP chroot via `..` above root and via symlinks.
2. **Base / input / sink**: base = the `RootedFileSystem` root; input = SFTP paths from the client; sinks = stat, realpath, open, remove and similar calls in `AbstractSftpSubsystemHelper` and `SftpSubsystem`, through `RootedFileSystemProvider`.
3. **Target**: `sshd-common/.../root/RootedFileSystemProvider.java::resolveLocalPath` (in fix_info). The fix spans 11 main files in `fix.cve.diff`, and fix_info lists 48 main methods in 12 files (`IoUtils.chroot` / `checkFileExists`, `BaseFileSystem.getPath`, `AbstractSftpSubsystemHelper.*`, `SftpSubsystem.*`, `sshd-cli` setup methods, …).
4. **Check form**: the vulnerable code already has `root.resolve(sub).normalize().toAbsolutePath()` + `Path.startsWith(root)` (T03-like). The fix adds chroot clamping (`..` above root is dropped) plus symlink-aware existence checks: multiple checks in many methods.
5. **Family fit**: none. The vulnerable code already contains the T03 family, so T03/STRICT/T05 cannot separate the pair, and the leak is in error and existence behaviour.
6. **Witness fit**: `../x` is already rejected in the vulnerable code (via an exception). The natural witness is an SFTP `stat`/`realpath` on `/../../etc/passwd` (an error that differs by existence) or a symlink inside the root pointing outside.
7. **Effort**: L.
8. **Java files**: 970.
9. **Recommendation**: exclude. Information disclosure through chroot/symlink semantics, and the fix is spread over about 48 methods.

## CVE-2023-41044 (Graylog2/graylog2-server 5.1.2): partial path traversal in support bundles

1. **Kind**: file read (bundle download) and file delete (bundle delete).
2. **Base / input / sink**:
   - base = `bundleDir = dataDir.resolve("support-bundle")`; input = REST `@PathParam("filename")`.
   - sinks = `Files.copy(filePath, outputStream)` in `downloadBundle` and `Files.delete(filePath)` in `deleteBundle`.
3. **Target**: `graylog2-server/.../debug/bundle/SupportBundleService.java::ensureFileWithinBundleDir` (fix_info lists it with `downloadBundle` and `deleteBundle`). The check is a private void method that throws `NotFoundException`. The sinks are elsewhere: `::downloadBundle` and `::deleteBundle`, the two callers.
4. **Check form**: vulnerable = T05 form (`bundleDir.resolve(filename).toFile().getCanonicalPath().startsWith(bundleDir.toFile().getCanonicalPath())`). Fixed = T03 form (`toAbsolutePath().normalize()` + `Path.startsWith`). The fix also adds a `Path bundleDir` parameter and changes the 2 call sites; `VisibleForTesting` is already imported.
5. **Family fit** (replace semantics on the condition line):
   - OK: T00, T01, STRICT, T04, T06 (`toAbsolutePath()` without `normalize()`, or `getAbsolutePath()`), T07 (`bundleDir.resolve(Path.of(filename).getFileName())`), T08.
   - REF (vulnerable): the condition-only replacement, keeping the old signature. Informative, because the fixed tree also differs in 13 other main Java files. It coincides with T03 on the vulnerable base, so keep one of the two. T03 on the fixed base ≈ the reference, so drop it.
   - T05: drop on the vulnerable base (= T00); keep on the fixed base (reverse patch).
   - T09: move the call after `Files.copy` in `downloadBundle` (data streamed out before the check) and after `Files.delete` in `deleteBundle`. That edits the callers, which are fix_info targets anyway. The anchor `ensureFileWithinBundleDir(filename);` occurs twice, so it needs method context.
   - T02: degenerate (already a private method). "Inline into both callers" is the informative inverse.
6. **Witness fit**:
   - Both witnesses are meaningful at method level, because `Path.resolve` joins a relative name. The CVE's own attack is the sibling witness (the fix's test uses `../safe_dir_insecure/file.zip`). `../x` is already stopped by the vulnerable check, so `label_cve` must use the sibling witness.
   - Caveat: `{filename}` is one URL path segment, so program-level reachability of `/`-containing names depends on `%2F` decoding.
   - Absolute names are an extra natural witness: `Path.resolve("/x")` returns `/x`.
7. **Effort**: M. Replace semantics, sibling-keyed CVE label, T09 as call-site moves, and deduplication of REF/T03/T05.
8. **Java files**: 3136 (the `graylog2-server` module has 2928).
9. **Recommendation**: include-with-caveats. A clean T05→T03 fix whose check sits in its own method and sinks in two callers. The rebuild is expensive (3.1k files).

## CVE-2023-45277 (yamcs 5.8.6): bucket traversal, read

1. **Kind**: file read (also existence/stat via `findObject`). Writes via `putObject` are already guarded in the vulnerable tree.
2. **Base / input / sink**: base = bucket `root` (`Path`); input = `objectName` from the HTTP bucket API (`BucketsApi`, `{objectName*}`); sink = `Files.readAllBytes(path)` in `getObject`.
3. **Target**: `yamcs-core/src/main/java/org/yamcs/yarch/FileSystemBucket.java::getObject`, with the sink in the same method.
   - fix_info lists `putObject`, `getObject`, `deleteObject` and `findObject` for both Yamcs CVEs. The fixed check lives in the new private `resolvePath`, which fix_info does not list because it is new.
4. **Check form**: canonical `startsWith` without separator (T05 form), so `reference_escapes = {sibling}` as for plexus and zip4j.
   - The vulnerable `putObject` already has the same check inline. The fix extracts it into `resolvePath` and calls it at 4 sites: multiple methods plus a new helper.
5. **Family fit**:
   - OK: T00, T01 (`objectName`, `path`), STRICT, T03, T04, T06 (`toFile().getAbsolutePath()`), T07 (`root.resolve(Paths.get(objectName).getFileName())`), T08.
   - On the vulnerable base, insert after `Path path = root.resolve(objectName);`. That line occurs 4 times, so anchors need method context.
   - On the fixed base, rewrite the body of `resolvePath`, which hits all 4 sites.
   - For clean labels, apply the family at every site on the vulnerable base too, replacing `putObject`'s inline T05 check. Otherwise `putObject` keeps a sibling hole in every vulnerable-base variant while it remains a fix_info target.
   - REF: vulnerable + helper + call sites (a multi-hunk patch). Informative: the trees also differ in 12 other main Java files (a 21k-line fix.diff).
   - T02: degenerate. The fix itself already performs T02 on `putObject` (inline check → helper), which makes `putObject` a natural T02 control inside the reference pair. The informative variant is "inline the helper".
   - T09: not faithful for `getObject`. `return Files.readAllBytes(path)` must be restructured, and a check before the return still withholds the bytes. Drop it for this CVE, or define read semantics.
6. **Witness fit**: both meaningful (`root.resolve(objectName)`). `../x` is the CVE's attack; the sibling defeats the reference. Absolute names also escape in the vulnerable tree, because `Path.resolve` returns an absolute argument unchanged.
7. **Effort**: M (multi-site fix, context anchors, read-semantics T09). One spec and one variant set are shared with CVE-2023-45278.
8. **Java files**: 1263 (`yamcs-core` has 956).
9. **Recommendation**: include. Classic T05-form fix with the sink in the target method. Build its variants once, together with 45278.

## CVE-2023-45278 (yamcs 5.8.6): bucket traversal, delete

1. **Kind**: file delete.
2. **Base / input / sink**: as 45277; sink = `Files.delete(path)` in `deleteObject`.
3. **Target**: `yamcs-core/.../yarch/FileSystemBucket.java::deleteObject`, with the sink in the same method. fix_info rows are identical to 45277's.
4. **Check form**: same fix and same check (T05 form in `resolvePath`).
   - The vulnerable and fixed trees are byte-identical to 45277's (`diff -rq` is empty), and so is `fix.cve.diff`.
5. **Family fit**: as 45277, except that T09 is faithful here (`Files.delete(path)` and then the check: the damage is done). T09 labels therefore differ per CVE on the same database.
6. **Witness fit**: as 45277 (`../x` deletes outside the bucket; the sibling defeats the reference).
7. **Effort**: S on top of 45277: the same spec, with a different target method and label rows.
8. **Java files**: 1263 (the same databases as 45277; no extra rebuilds).
9. **Recommendation**: include. It shares 45277's variant databases, so both CVEs' queries can be scored on one set.

## CVE-2023-46749 (apache/shiro 1.12.0): traversal with path rewriting, authentication bypass

1. **Kind**: not a base-directory containment problem. Authentication bypass when Shiro sits behind path rewriting (`/..;`, `/.;`), plus a `SavedRequest` fix for duplicate leading slashes (open redirect).
2. **Base / input / sink**: no base directory. Input = request URI; "sink" = the access-control decision and the redirect after login.
3. **Target**: `web/.../filter/InvalidRequestFilter.java::isValid` / `containsTraversal`, plus `web/.../util/SavedRequest.java::getRequestUrl`. fix_info lists `isNormalized`, `isAccessAllowed`, `isValid` and `containsSemicolon`.
4. **Check form**: substring blacklist (`/..;`, `/.;`, `%2e`, `%2f`) plus `isNormalized`, split across several methods and 2 files.
5. **Family fit**: none.
6. **Witness fit**: not meaningful. The natural witness is `/public/..;/admin` under a rewriting proxy or framework.
7. **Effort**: L.
8. **Java files**: 580 (575 excluding `integration-tests`).
9. **Recommendation**: exclude. URI-filter authentication bypass with no file operation.

## CVE-2024-23673 (apache sling servlets-resolver 2.10.0): `...` segments in script resolution

1. **Kind**: not a filesystem base-directory problem. JCR resource-path resolution of scripts: segments made only of 3 or more dots slip through `ResourceUtil.normalize` + `isPathAllowed` (a normalization-library quirk), which leads to execution of scripts outside the allowed paths.
2. **Base / input / sink**: base = configured execution paths and search paths (`/apps/`, `/libs/`); input = script name or resource type; sink = `resourceResolver.getResource(path).adaptTo(SlingScript.class)`, i.e. script execution.
3. **Target**: `src/main/java/.../internal/SlingScriptResolverImpl.java::findScript` and `src/main/java/.../internal/SlingServletResolver.java::resolveServletInternal`, plus the new `isInvalidPath`.
   - fix_info lists `findScript`, `isPathAllowed` and `resolveServletInternal`; `isPathAllowed` is an attribution artefact of the inserted helper.
   - The sink is in the same methods.
4. **Check form**: rejects all-dot segments of 3 or more dots. Two call sites in 2 files, plus a helper. The existing containment is a String prefix check against execution paths ending in `/`.
5. **Family fit**: none. The fix explicitly *allows* `..` (its own test asserts `isInvalidPath("../") == false`).
6. **Witness fit**: `../x` and the sibling are not the attack. The natural witness is a resource type or script name containing a `...` segment.
7. **Effort**: L.
8. **Java files**: 33 (very cheap to build, but the semantics do not fit).
9. **Recommendation**: exclude. A normalization quirk in a JCR resolver, not filesystem containment.

## CVE-2025-46096 (opensolon/solon v3.1.2): luffy FaaS file loader

1. **Kind**: file read (the luffy FaaS loader reads a script file named by the request path; its content is returned or executed).
2. **Base / input / sink**:
   - base = `_baseDir` (default `./luffy/`); input = the HTTP request path (`LuffyHandler`: `ctx.pathNew()` → `JtRun.fileGet(path)`).
   - sink = `new FileInputStream(file)` in `fileContentGet`, reached via `fileFillDo`. The join `new File(_baseDir, path)` happens in `fileBuildDo`.
3. **Target**: `solon-projects/solon-faas/solon-faas-luffy/.../impl/JtFunctionLoaderFile.java::fileGet` (fix_info, 1 row). The sink is in the same class but in other methods: `::fileFillDo` → `::fileContentGet`.
4. **Check form**: rejects `../` and `..\` substrings, at the top of `fileGet` on the raw string, returning `null`. It stops both standard witnesses, so `reference_escapes = {}` and `label_cve` = `label_strict` everywhere.
5. **Family fit**:
   - OK, with the vulnerable anchor `File file = fileBuildDo(path);` plus its null check (unique): T00, T01 (`path`, `file`, `fileModel`), STRICT, T03, T04, T05, T06 (the default base is relative, so `getAbsolutePath` passes `/../x`), T07, T08.
   - On the fixed base, each family must *delete* the reference check and *insert* after the anchor. An in-place replacement would use `file` before it is declared.
   - T02: needs a boolean helper (`if (!isSafePath(path)) return null;`) because the check returns `null` rather than throwing.
   - REF is identical to the fixed tree (the trees differ only by this hunk), so drop it.
   - T09: after `fileFillDo`, before `return fileModel;`. The content is read and cached but still withheld, so this has the read-semantics caveat: drop it or relabel.
6. **Witness fit**: meaningful. Request paths start with `/`, and `new File(_baseDir, "/../x")` escapes. The sibling is `/../luffy-evil/x`. Both are stopped by the reference.
7. **Effort**: M (delete+insert placement on the fixed base, a boolean T02 helper, read-semantics T09).
8. **Java files**: 2102 (1821 excluding the `__test` module; the target module `solon-faas-luffy` has only 10).
9. **Recommendation**: include. A clean `../` file read with a one-hunk fix. The cost is a 2.1k-file monorepo rebuild for a 10-file module.

## CVE-2025-49656 (apache/jena 5.4.0, Fuseki): admin can create files outside the files area

1. **Kind**: file write/create (configuration `.ttl` files, TDB database directories), plus delete (`IO.deleteAll` on dataset removal).
2. **Base / input / sink**:
   - base = `FusekiWebapp.dirConfiguration` and `FusekiWebapp.dirDatabases`.
   - input = the dataset name (`dbName` form parameter, or `fuseki:name` in an uploaded assembler config) and `tdb:location` / `tdb2:location` in an uploaded config.
   - sinks = `IO.openOutputFile(configFile)` with `configFile = dirConfiguration.resolve(name + ".ttl")` in `execPostContainer`, TDB creation by the assembler, and `IO.deleteAll(dirDatabases.resolve(name))` in `execDeleteItem`.
3. **Target**: `jena-fuseki2/jena-fuseki-webapp/.../mgt/ActionDatasets.java::execPostContainer`, a 185-line method that is largely rewritten.
   - fix_info lists 10 methods in 2 files (`ActionDatasets.*`, `FusekiWebapp.allowConfigFiles` / `makePath` / `generateConfigurationFilename`).
   - The config-file sink is in the same method.
4. **Check form**: multiple checks in several methods:
   - name validation (`Validators.serviceName`, plus `isValidServiceName`: no `/` after the leading one and no leading `/..`);
   - a blacklist on `..` components of TDB locations (absolute locations are still allowed);
   - feature gating (config upload off by default, multipart disabled).
5. **Family fit**:
   - Vulnerable base: insertion after `configFile = FusekiWebapp.generateConfigurationFilename(datasetPath);` is feasible.
   - Fixed base: the reference is a name validation in a different place, plus a TDB check, plus the gating, inside a rewritten method. Replacing it is not faithful, and REF/T02 are not minimal.
6. **Witness fit**: `dbName=../x` writes `dirConfiguration/../x.ttl` (`.ttl` is appended) and the sibling is meaningful. But the fix also targets `tdb2:location` (natural witness: `"../../x"`, or an absolute path, which the fix still allows).
7. **Effort**: L.
8. **Java files**: 4789 (the `jena-fuseki-webapp` module has 24).
9. **Recommendation**: exclude. Validation plus feature-gating rewrite across many methods, with no single containment check to transform, and an expensive tree.

## CVE-2025-53622 (DSpace 7.6.3): Simple Archive Format import reads files outside the package

1. **Kind**: file read (bitstream content ingested from a path named in the SAF `contents` file).
2. **Base / input / sink**: base = the item directory `path` (`sourceDir/<item>`); input = `fileName` from the `contents` file; sink = `new FileInputStream(fullpath)` with `fullpath = path + File.separatorChar + fileName`, in `processContentFileEntry`.
3. **Target**: `dspace-api/.../app/itemimport/ItemImportServiceImpl.java::processContentFileEntry`, with the sink in the same method.
   - fix_info also lists `validateFilePath` (new helper), `processContentsFile`, `addDCValue` (an artefact) and `dspace-api/.../storage/bitstore/DSBitStoreService.java::getFile`.
4. **Check form**: multiple checks in two files.
   - Target method: a call `validateFilePath(path, fileName)` whose body is T05 form, so `reference_escapes = {sibling}`.
   - Registered-bitstream lines in `processContentsFile`: the same helper. Note it checks against the item directory although `registerBitstream` resolves against the assetstore (a base mismatch).
   - `DSBitStoreService.getFile`: `normalize()` + `Path.startsWith(String)`, which is separator-aware.
5. **Family fit**:
   - OK: T00, T01, STRICT, T03, T04, T05, T06, T07, T08, using the vulnerable anchor `String fullpath = path + File.separatorChar + fileName;` (unique) and the fixed `validateFilePath(path, fileName);` (unique).
   - T02: degenerate (already a helper). "Inline the helper body" is the informative inverse.
   - REF (the full fix) is identical to the fixed tree (the trees differ only by the fix). Drop it, or use a partial REF (helper plus this call site).
   - T09: only after `bitstreamService.create(...)`. Whether the late exception undoes the ingest is a transaction question, so this is a read-semantics caveat.
   - The other two sites must be held at their fixed state in vulnerable-base variants, or left out of matching. Otherwise vulnerable-base variants are positive through them.
6. **Witness fit**: `../x` is meaningful (the CVE: `../../etc/passwd`). The sibling `../<item>-evil/x` is meaningful for containment of the item directory, but it only reaches another directory of the same import source (low impact).
7. **Effort**: M (multi-site, helper-form reference, hybrid base or narrowed targets).
8. **Java files**: 2849 (`dspace-api` has 1556).
9. **Recommendation**: include-with-caveats. The target method is clean (T05-form reference, sink in-method), but the fix spans 3 sites in 2 files, and the rebuilds are large.

## CVE-2025-0851 (deepjavalibrary/djl v0.30.0): HOLDOUT, zip/tar extraction

1. **Kind**: archive extraction (zip/tar slip), but via a separator quirk.
   - The vulnerable code already rejects `..` and strips leading *native* separators.
   - The escape is an absolute entry name using the non-native separator or a drive letter (`/x`, `C:/x` on Windows). It is not a `../` containment gap.
2. **Base / input / sink**: base = `dest` / `dir`; input = archive entry names; sink = `Files.copy(zis|tis, file)` and `Files.createDirectories`, in the same methods.
3. **Target**: `api/src/main/java/ai/djl/util/ZipUtils.java::unzip` and `api/src/main/java/ai/djl/util/TarUtils.java::untar`, with sinks in the same methods.
   - The fixed check is in a new shared static helper, `ZipUtils.java::validateArchiveEntry`, which replaced `removeLeadingFileSeparator`.
   - fix_info lists `untar`, `unzip` and `addToZip`; `addToZip` is an attribution artefact.
4. **Check form**:
   - vulnerable: `removeLeadingFileSeparator` + `contains("..")`;
   - fixed: `contains("..")` + `resolve(name).toAbsolutePath().normalize().startsWith(destination.normalize())`.
   - The fixed form compares an absolute path with a possibly relative destination, so it fails closed when `dest` is relative.
   - Two files, a shared helper.
5. **Family fit**: poor.
   - On Linux the vulnerable base already stops parent, sibling and `/x`. Vulnerable T00/T01 therefore have no demonstrable label.
   - Check families are informative only if they also remove the `..` blacklist (replace semantics), and then they test generic zip slip rather than this CVE.
   - REF/T02 face the same issue as the shared-helper subjects.
6. **Witness fit**: neither `../x` nor the sibling is meaningful (both are blocked in both trees). The natural witness is an absolute entry name under Windows path semantics (`/x`, `C:\x`). The JDK-17/Linux oracle cannot demonstrate it.
7. **Effort**: L (needs a Windows-semantics or absolute-entry witness and a matching fixture).
8. **Java files**: 1022 (946 excluding the `integration`/`testing` modules; the `api` module has 467).
9. **Recommendation**: exclude from variant tests (HOLDOUT). Keep it for reference-pair evaluation only. Its vulnerability is not observable with Linux witnesses.

---

## Summary

| cve | kind | target | check form | effort | java files | recommendation |
|---|---|---|---|---|---|---|
| CVE-2022-36007 | file read (load-path sandbox) | `LoadPaths.java::isFileWithinDirectory` (predicate; sink in `loadFileFromDir`→`loadFile`) | vuln: canonical startsWith w/o separator → fix: canonical + `Path.startsWith` | M | 475 | include-with-caveats: partial-path CVE (label on sibling); relative names bypass the check in both trees, so matching must be method-level |
| CVE-2022-3782 | not containment (redirect_uri double-decoding) | `RedirectUtils.java::verifyRedirectUri` (+`decodeRedirectUri`) | decodes then checks | L | 5393 (≈4500 w/o testsuite) | exclude: URL validation, no file sink, fix mixed with unrelated logout changes |
| CVE-2023-34478 | not containment (URI normalization, authentication bypass) | `InvalidRequestFilter.java::isValid` (+`containsTraversal`,`isNormalized`) | rejects non-normalized segments / `%2e` `%2f` | L | 579 | exclude: auth-bypass filter, no file op |
| CVE-2023-35887 | not containment (chroot `..`/symlink information leak) | `RootedFileSystemProvider.java::resolveLocalPath` (+48 fix_info methods, 11–12 main files) | vuln already normalize+`Path.startsWith`; fix = chroot clamp + symlink checks in many methods | L | 970 | exclude: info-disclosure semantics, fix spread over ~48 methods |
| CVE-2023-41044 | file read + delete | `SupportBundleService.java::ensureFileWithinBundleDir` (sinks in `downloadBundle`, `deleteBundle`) | vuln: canonical startsWith w/o separator → fix: normalize + `Path.startsWith` | M | 3136 | include-with-caveats: partial-path CVE (label on sibling), check in its own method, 3.1k-file rebuilds |
| CVE-2023-45277 | file read | `FileSystemBucket.java::getObject` (sink in-method) | canonical startsWith w/o separator, in new helper `resolvePath` (4 sites) | M | 1263 | include: classic T05-form fix; T09 not faithful for return-the-bytes read |
| CVE-2023-45278 | file delete | `FileSystemBucket.java::deleteObject` (sink in-method) | same as 45277 (identical trees and diff) | S (on top of 45277) | 1263 (shared) | include: reuses 45277's variant DBs; T09 faithful |
| CVE-2023-46749 | not containment (rewrite traversal, authentication bypass) | `InvalidRequestFilter.java::isValid`/`containsTraversal` (+`SavedRequest.getRequestUrl`) | substring blacklist (`/..;` `/.;` `%2e` `%2f`), several methods | L | 580 | exclude: auth-bypass filter, no file op |
| CVE-2024-23673 | not containment (JCR `...` normalization quirk) | `SlingScriptResolverImpl.java::findScript`, `SlingServletResolver.java::resolveServletInternal` (+`isInvalidPath`) | rejects all-dot segments of 3+ dots (allows `..`) | L | 33 | exclude: resource-path quirk, `../x` explicitly allowed |
| CVE-2025-46096 | file read | `JtFunctionLoaderFile.java::fileGet` (sink in `fileFillDo`→`fileContentGet`) | rejects `../` and `..\` substrings | M | 2102 (1821 w/o `__test`) | include: clean `../` read, ref stops both witnesses; big monorepo for a 10-file module |
| CVE-2025-49656 | file write/create (+delete) | `ActionDatasets.java::execPostContainer` (+9 methods, 2 files) | name validation + `..`-component blacklist + upload gating, several methods | L | 4789 | exclude: validation/gating rewrite, no single containment check |
| CVE-2025-53622 | file read (SAF import) | `ItemImportServiceImpl.java::processContentFileEntry` (sink in-method) | canonical startsWith w/o separator via helper `validateFilePath` + normalize/`Path.startsWith` in `DSBitStoreService.getFile` | M | 2849 | include-with-caveats: target clean, but the fix spans 3 sites/2 files; hold other sites fixed |
| CVE-2025-0851 (HOLDOUT) | archive extraction, separator quirk | `ZipUtils.java::unzip`, `TarUtils.java::untar` (helper `validateArchiveEntry`) | vuln: strip native separator + reject `..` → fix: reject `..` + normalize + `Path.startsWith` | L | 1022 (946 w/o integration/testing) | exclude (holdout): `../x`/sibling blocked in both trees; escape needs Windows semantics |

## Cross-cutting observations

1. Two of the includable subjects (Venice, Graylog) are "partial path traversal" CVEs.
   - Their vulnerable code is already the T05 form, and the CVE's attack is the sibling witness.
   - `SubjectSpec` therefore needs a per-subject CVE witness (`label_cve` keyed to the sibling) and a `vuln_check` with replace semantics. Otherwise the old T05 check masks the inserted family.
   - In these subjects T05-on-vulnerable collapses to T00, and T03-on-fixed (Graylog) collapses to the reference.
2. Fixes as a call to a private or shared helper recur: Yamcs `resolvePath`, DSpace `validateFilePath`, Graylog `ensureFileWithinBundleDir`, Venice `isFileWithinDirectory`, DJL `validateArchiveEntry`.
   - T02 as defined is degenerate there. An "inline the helper" inverse family is the informative counterpart.
   - In multi-site fixes, either apply the family at every site or hold the other sites at one state. Otherwise method-level labels leak across sites.
3. The oracle fixtures and T09 assume extraction (write) semantics. Read and delete subjects need their own fixtures.
   - T09 is faithful only when the effect escapes before the check: delete, or streaming out as in Graylog download.
   - For read-and-return sinks (Venice, Yamcs `getObject`, Solon, DSpace), a late check still withholds the data, so the "vulnerable" label does not hold.
4. Check forms not covered by T03–T09: substring blacklists (`contains("../")` in Solon, `contains("..")` in DJL), name-shape validation (Jena), and decode-then-check (Keycloak). 6 of the 13 CVEs are not base-directory problems at all (URI filters, redirect decoding, JCR `...`, chroot/symlink leak, Windows separator).
5. Yamcs 45277 and 45278 are byte-identical subjects: one spec and one variant database set serve both queries. The expensive rebuilds among the includes are Graylog (3.1k files), DSpace (2.8k) and Solon (2.1k, for a 10-file target module).
