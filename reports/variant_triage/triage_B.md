# Variant-test triage, batch B (path-traversal CVEs)

Read-only triage against `docs/CHALLENGES.md` and `src/lwt/challenges.py`
(families T00-T09, REF, STRICT; witnesses `parent` = `../x`, `sibling` = `../<base>-evil/x`).
Sources: `$LWT_DATA_ROOT/data/subjects/src/<CVE>/{vulnerable,fixed,fix.cve.diff}`,
`upstream/qlcoder/data/{fix_info,project_info}.csv`. Nothing was built or run.

"Java files" = `.java` files under `*/src/main/*` of the vulnerable tree (tests excluded).
"Trees differ" = main-source `.java` files that differ between vulnerable and fixed trees
(a large number means the vulnerable-base variants also carry incidental differences).

---

## CVE-2019-17572 (Apache RocketMQ 4.6.0)
1. **Kind:** file write / directory creation (a topic directory under the store). The fix is an input allowlist, not a containment check.
2. **Base / input / sink:** base `<storePathRootDir>/consumequeue`. Input: the topic name in send-message or create-topic requests (auto-create on). Sink: `store/.../ConsumeQueue.java` constructor (`storePath + File.separator + topic + File.separator + queueId`, also `ConsumeQueueExt`), with files created by MappedFileQueue.
3. **Target:** the check is in a new class, `broker/src/main/java/org/apache/rocketmq/broker/topic/TopicValidator.java::validateTopic`, called from `broker/.../processor/AbstractSendMessageProcessor.java::msgCheck` and `broker/.../processor/AdminBrokerProcessor.java::updateAndCreateTopic`. fix_info lists 12 methods. Most are unrelated renames and refactors (`UtilAll.String2List`→`string2List`, ACL handlers, comment-only changes in client `Validators`), and `validateTopic` itself is not listed. The sink is in a different module (store).
4. **Check form:** regex allowlist `^[%|a-zA-Z0-9_-]+$`, plus a length limit and a reserved-name check, in a helper class called at two entry points.
5. **Families:** the containment families (STRICT, T03, T05-T07, T09) cannot be written in the target's terms. `msgCheck` has neither a base directory nor a resolved path; the store path is built later, in another module. REF means adding the new class and both call sites. T02 is meaningless because the check is already extracted. Only T00 and T01 are realistic.
6. **Witness:** `../x` and `../consumequeue-evil/x` as topic names would be meaningful (the topic is joined to the consumequeue directory). But the sink is several asynchronous calls away, across modules.
7. **Effort:** L.
8. **Java files:** 727 (15 modules). Trees differ: 14.
9. **Recommendation: exclude.** The fix is a name allowlist at protocol entry points, far from a cross-module sink, and fix_info is mostly noise.

## CVE-2019-17640 (vertx-web 3.9.3)
1. **Kind:** file serve, but the bug is a separator quirk (Windows backslash), not containment.
2. **Base / input / sink:** base `webRoot`. Input: the URL-decoded request path. Sink: `StaticHandlerImpl::sendStatic` → `getFile` (`webRoot + Utils.pathOffset(path, ctx)`) → file props and `sendFile`.
3. **Target:** `vertx-web/src/main/java/io/vertx/ext/web/handler/impl/StaticHandlerImpl.java::handle` (matches fix_info; fix_info also lists two test methods). The sink is in other methods of the same class.
4. **Check form:** no containment check. The fix replaces `\` with `/` before the existing lexical `HttpUtils.removeDots`, i.e. separator normalization before dot removal.
5. **Families:** REF and T02 have no check to move. Inserted containment checks would test a different condition from the CVE. All check families should be dropped; at most T00 and T01 remain.
6. **Witness:** `../x` is already removed by `removeDots` in the vulnerable version. The natural witness, `..\..\x` (`%5c`), traverses only on Windows. On Linux (where our oracle runs) `\` is an ordinary filename character, so no escape can be demonstrated.
7. **Effort:** L (needs an OS-specific witness).
8. **Java files:** 295. Trees differ: 2 (one unrelated).
9. **Recommendation: exclude.** It is a Windows-only separator quirk, the vulnerable version already stops `../x`, and there is no containment check to vary.

## CVE-2020-17519 (Apache Flink 1.11.2)
1. **Kind:** file read / serve (REST download of JobManager logs).
2. **Base / input / sink:** base `logDir` (a field). Input: the REST path parameter `LogFileNamePathParameter` (a double-encoded `..%252f` arrives as `../`). Sink: `AbstractJobManagerFileHandler::respondToRequest` → `HandlerUtils.transferFile(ctx, file, req)`.
3. **Target:** `flink-runtime/src/main/java/org/apache/flink/runtime/rest/handler/cluster/JobManagerCustomLogHandler.java::getFile` (matches fix_info). The sink is elsewhere: `flink-runtime/.../cluster/AbstractJobManagerFileHandler.java::respondToRequest`, which is identical in both trees.
4. **Check form:** a basename sanitizer, `new File(param).getName()`, applied before `new File(logDir, filename)`. It is a one-expression change, not a containment check.
5. **Families:** the target is 7 lines, declares no `throws`, and fails by returning `null` (which gives a 404).
   - Vulnerable base: insert a check on `new File(logDir, filename)` after `String filename = ...;` and return `null` on failure. The canonical forms need a try/catch for IOException.
   - STRICT, T03, T04, T05, T06, T07 and T08 all fit.
   - **T09: drop.** The read happens in the caller, after `getFile` returns.
   - **REF:** the reference fix rewrites an expression, so REF means *replacing* the `String filename = ...` line. Current code only inserts.
   - **T02:** needs a value-returning extraction (`String filename = baseName(...)`), not a void check method.
   - Fixed base: replace the 3-line reference (two comment lines plus the statement) with the raw line plus the family check. This needs per-base check text.
   - **T01:** only `handlerRequest` and `filename` can be renamed; `logDir` is a field.
6. **Witness:** both witnesses are meaningful (a relative path joined to `logDir`). The basename fix stops both, so `reference_escapes` = {} and the two labels agree.
7. **Effort:** M.
8. **Java files:** 6511 (134 modules; flink-runtime alone has 1792 and depends on flink-core and others). Trees differ: 1746 (the 1.11.2 tag vs the fix commit on master).
9. **Recommendation: include-with-caveats.** The fit is clean, but every variant is a full rebuild of about 6.5k files. It is feasible only if the reference database builds within the time limit, or if per-module builds are allowed.

## CVE-2020-5405 (spring-cloud-config 2.1.6)
1. **Kind:** file read through a Spring `Resource`. The base location itself is attacker-influenced: the label or profile is substituted into the search location.
2. **Base / input / sink:** base: a native search location such as `file:/cfg/{label}`, resolved by `NativeEnvironmentRepository.getLocations`. Input: the `label` and `profile` path variables (`(_)` becomes `/` in `ResourceController.resolveLabel`). Sink: `ResourceController::retrieve` and `binary` → `resource.getInputStream()`.
3. **Target:** the security part is in `spring-cloud-config-server/.../resource/GenericResourceRepository.java::findOne`, which calls the new private methods `isInvalidEncodedLocation` and `isInvalidLocation`. fix_info lists 11 methods in 6 files (one of them a test), most unrelated (origin tracking, `Environment.normalize`/`denormalize`, media types). Trees differ: 63. The sink is in ResourceController.
4. **Check form:** rejects `..` substrings in the location after URL decoding and separator cleanup. This is a blacklist, not containment. The vulnerable `findOne` already rejects `..` in `path` (`isInvalidPath`, `isInvalidEncodedPath`).
5. **Families:** a containment check would need the search-location root *before* substitution, and `findOne` only receives resolved locations from the service. So STRICT and T03-T07 cannot be written in the target's terms. REF means adding the new private methods and the call; T02 is already extracted.
6. **Witness:** `../x` in `path` is already rejected. The CVE's witness is a label such as `..(_)..(_)x`, which uses the subject's slash placeholder. Both standard witnesses would have to be delivered that way.
7. **Effort:** L.
8. **Java files:** 138.
9. **Recommendation: exclude.** The fix is a blacklist on an attacker-influenced base, spread over several methods mixed with unrelated changes, and the witnesses need subject-specific encoding.

## CVE-2020-5410 (spring-cloud-config 2.1.8)
1. **Kind:** file read through a Spring `Resource`, via an encoded-slash quirk.
2. **Base / input / sink:** base: each search-location `Resource`. Input: `path` (`/{name}/{profile}/{label}/**`). Sink: `ResourceController::retrieve` and `binary` → `resource.getInputStream()`.
3. **Target:** `spring-cloud-config-server/.../resource/GenericResourceRepository.java::findOne` (matches fix_info), plus the new methods `.../support/PathUtils.java::checkResource` and `isResourceUnderLocation` in a different file. The sink is elsewhere.
4. **Check form:** several checks across several methods:
   - a URL-string `resourcePath.startsWith(cleanPath(locationPath) + "/")` (with a separator);
   - `!isInvalidEncodedPath(resourcePath)`;
   - an allowed-locations list;
   - all of it depending on the Resource class (UrlResource, ClassPathResource).

   The vulnerable version already rejects `../` after `cleanPath` and decodes `path` before checking it.
5. **Families:** REF needs the new PathUtils methods and a restructured loop (the `locationResources` list). T02 is already extracted. The File-based families (canonical, `toPath`) don't apply to classpath resources and would need `Resource.getFile()`, which changes semantics.
6. **Witness:** `../x` is already rejected. The regression test's witness is an absolute path whose first `/` is encoded as `%2f`. The sibling witness has no natural form here.
7. **Effort:** L.
8. **Java files:** 140. Trees differ: 2.
9. **Recommendation: exclude.** It is a decoding quirk, the vulnerable version already stops `../x`, and the check is spread over two files and works on Resource URLs.

## CVE-2020-8570 (kubernetes-client/java 9.0.1)
1. **Kind:** archive extraction (tar slip).
2. **Base / input / sink:** base `destination` (a local Path). Input: tar entry names from `tar cz` run inside the pod, which a malicious container controls. Sink: `new FileOutputStream(f)`, plus `f.mkdirs()` and `parent.mkdirs()`, in the target method.
3. **Target:** `util/src/main/java/io/kubernetes/client/Copy.java::copyDirectoryFromPod`. fix_info names the 6-argument overload `(String,String,String,String,Path,boolean)`, which the fix adds; the vulnerable tree has the 5-argument overload, and the other overloads delegate. The sink is in the same method.
4. **Check form:** lexical normalize-and-reject of the entry name: `FilenameUtils.normalize(entry.getName())`, throw if the result is null, then build `f` from the normalized name. The fixed tree uses commons-io 2.8.0, which already includes the CVE-2021-29425 fix.
5. **Families:** all apply (T00-T09, REF, STRICT), with these adjustments:
   - **(a)** The reference fix changes the path expression (to `normalName`) instead of adding a standalone check. REF therefore *replaces* `File f = new File(destination.toFile(), entry.getName());` with the 5-line block. Fixed-base families must restore `entry.getName()`, so the replaced region includes the `File f` line and the fixed-base text is the vulnerable line plus the check.
   - **(b)** T02 needs a value-returning helper.
   - **(c)** T01's `method_span` takes the *first* overload, which is a delegating one-liner, so it needs an overload or signature selector.
   - **(d)** The vulnerable tree has no commons-io dependency (the fix adds it to util/pom.xml), so REF needs commons-io in the compile dependencies.
   - T09's late anchor goes after the `try (OutputStream fs = new FileOutputStream(f)) {...}` block; `ByteStreams.copy(archive, fs);` occurs exactly once in each tree.
6. **Witness:** `../x` and `../<dest>-evil/x` are exactly the attack. `normalize` returns null for both, so `reference_escapes` = {} and the two labels agree.
7. **Effort:** M.
8. **Java files:** 962 (770 of them in the generated `kubernetes/` model module; `util` has 71). Trees differ: 776.
9. **Recommendation: include.** It is a textbook tar slip with the sink in the target method, the best fit in this batch after the goomph holdout.

## CVE-2021-29425 (Apache commons-io 2.6)
1. **Kind:** a bug in a normalization library. `FilenameUtils.normalize("//../foo")` and `"\\\\..\\foo"` came back unchanged because `..` was accepted as a UNC host name.
2. **Base / input / sink:** none inside the library; callers use the result to build paths.
3. **Target:** fix_info lists only test methods (`FilenameUtilsTestCase::testNormalize` and `testNormalize_with_nullbytes`), and fix.cve.diff touches only the test file. The real change is in `src/main/java/org/apache/commons/io/FilenameUtils.java::getPrefixLength`, plus the new `isValidHostName`, `isIPv4Address`, `isIPv6Address` and `isRFC3986HostName`. Trees differ: 153 (2.6 vs a later release).
4. **Check form:** host-name validation inside UNC-prefix parsing.
5. **Families:** none apply: there is no containment check and no main-code target.
6. **Witness:** `//../foo` as an argument to `normalize`; nothing relative to a directory.
7. **Effort:** not applicable.
8. **Java files:** 118.
9. **Recommendation: exclude.** It is a bug in a normalization library, and fix_info targets only tests.

## CVE-2022-22931 (Apache James 3.6.0)
1. **Kind:** file read, write and delete in the Sieve script repository, plus maildir folder creation. Two separate components.
2. **Base / input / sink:** bases: the Sieve root (`fileSystem.getFile(SIEVE_ROOT)`) and the maildir root. Inputs: username, script name (ManageSieve) and mailbox name. Sinks: script read, write, rename and delete, and the active-script files, in SieveFileRepository; folder operations in MaildirStore and MaildirFolder.
3. **Target:** fix_info names the new methods `server/data/data-file/.../SieveFileRepository.java::enforceRoot` and `mailbox/maildir/.../MaildirFolder.java::validateWithinFolder`, neither of which exists in the vulnerable tree, plus a test. `enforceRoot` is called at about 7 sites (getUserDirectory, getScriptFile, putScript, renameScript, setActive ×2, …). `validateWithinFolder` is called from MaildirStore, which is not in fix.cve.diff.
4. **Check form:** `normalize` + `Path.startsWith` (no `toAbsolutePath`) in helper methods with many call sites in two files, plus a `/` blacklist on script names.
5. **Families:** per-site variants are possible, but the checks interact: the user directory is checked against the global root, and script names against `/`. Labels would depend on which sites keep their check. REF means adding the helper, a field and 7 calls; T02 is already extracted.
6. **Witness:** `../x` is meaningful for usernames and script names, and the sibling witness against the Sieve root. But staying inside the user's own directory (the test `../other/script`) is enforced by the `/` blacklist, not by containment.
7. **Effort:** L.
8. **Java files:** 3126 (196 modules). Trees differ: 64.
9. **Recommendation: exclude.** The fix spans many sites in two components, and the build is very large.

## CVE-2022-23082 (WhiteSource CureKit 1.1.3)
1. **Kind:** a path-containment predicate in a utility library, with no file operation.
2. **Base / input / sink:** base: the `baseDirPath` argument. Input: the `filePath` argument, a whole path such as `base + "/" + userInput`. Sink: none (callers act on the result).
3. **Target:** `src/main/java/io/whitesource/cure/FileSecurityUtils.java::isFileOutsideDir` (matches fix_info). No sink.
4. **Check form:** the vulnerable version is a canonical `startsWith` without a separator, which is exactly T05. The fix is canonical + `Path.startsWith` (component-wise), in a single `return` expression.
5. **Families:** the method *is* the check, so both bases reduce to rewriting the return expression, and inserting a check into the vulnerable base is meaningless.
   - Applicable: T00, T01, STRICT, T03, T04, T05 (identical to the vulnerable code) and T06.
   - **T02:** needs a `private static boolean` helper; current T02 emits a void instance method.
   - **REF:** identical to the fixed tree; drop.
   - **T07 and T08:** degenerate, because the predicate returns a constant "inside". Drop them, or keep them as controls.
   - **T09:** drop (there is no write).
6. **Witness:** the input is a whole path, so the witnesses become `<base>/../x` and `<base>/../<base>-evil/x`. The vulnerable version already stops the parent witness. **The CVE's own attack is the sibling witness** (its regression test checks `/usr/foo/../foo-bar/bar` against `/usr/foo`), so label_cve must use the sibling witness here.
7. **Effort:** M.
8. **Java files:** 3 (the cheapest possible build; needs lombok and commons-io on the classpath).
9. **Recommendation: include-with-caveats.** It is cheap and purely tests whether a query recognizes check forms (T05 vs STRICT/T03), but it has no sink and the CVE's witness is the sibling one.

## CVE-2022-23457 (OWASP ESAPI 2.2.3.1)
1. **Kind:** a validator API ("is this directory inside the parent?") with no file operation in the library.
2. **Base / input / sink:** base: the `parent` File argument. Input: the `input` directory path, a whole path that must exist, be a directory and equal its own canonical path. Sink: none in ESAPI; `isValidFileUpload` and similar methods only validate too.
3. **Target:** `src/main/java/org/owasp/esapi/reference/DefaultValidator.java::getValidDirectoryPath` (matches fix_info). The 4-argument overload is the first declaration; the 5-argument one delegates. No sink.
4. **Check form:** the vulnerable version is a canonical `startsWith` without a separator (T05). The fix is `dir.getCanonicalFile().toPath().startsWith(parent.getCanonicalFile().toPath())`. Both are followed by a `canonical.equals(input)` check.
5. **Families:**
   - STRICT, T03, T04, T05 (identical to the vulnerable code), T07 and T08 apply.
   - **T06: drop.** The later `canonical.equals(input)` check rejects any non-canonical input, so an absolute-path check behaves like T05 (the same reason as plexus-archiver's T06 drop).
   - **T09: drop.** There is no write, and code after `return` does not compile.
   - **REF:** degenerate. The vulnerable code already has the T05 check, and the trees differ only by that line plus 5 unrelated files (logging and other reference classes).
   - **T02:** works as a void check method that throws ValidationException and takes `dir`, `parent`, `context` and `input`.
6. **Witness:** `../x` never passes, because the canonical path differs from the input. The natural witnesses are existing absolute directories: one outside the parent (such as `/tmp/other`, already stopped by the vulnerable check) and `<parent>-evil` (the CVE). label_cve must use the sibling witness.
7. **Effort:** M.
8. **Java files:** 212. Trees differ: 6.
9. **Recommendation: include-with-caveats.** It is like CureKit (a check-form test with no sink), plus a canonical-equality guard that makes T06 meaningless.

## CVE-2022-26884 (Apache DolphinScheduler 2.0.5)
1. **Kind:** file read and file delete over the log server's RPC.
2. **Base / input / sink:** base: `System.getProperty("DOLPHINSCHEDULER_HOME")`. Input: the absolute `path` in RPC request bodies (GET_LOG_BYTES, VIEW_WHOLE_LOG, ROLL_VIEW_LOG, REMOVE_TAK_LOG). Sinks:
   - `LoggerRequestProcessor::getFileContentBytes` (FileInputStream);
   - `LoggerRequestProcessor::readPartFileContent` (`Files.lines`);
   - `dolphinscheduler-common/.../LoggerUtils::readWholeFileContent`;
   - `taskLogFile.delete()` inline in `process`.
3. **Target:** fix_info names `dolphinscheduler-server/.../log/LoggerRequestProcessor.java::checkPathSecurity`, which is new and absent from the vulnerable tree. It is called at four sites in `::process`, so the matching targets should include `process`. The sinks are elsewhere (the three read methods) plus the delete in `process`.
4. **Check form:** a raw-string `path.startsWith(dsHome)`, with no separator and no canonicalization, plus `!path.contains("../")` and `path.endsWith(".log")`.
5. **Families:**
   - The trees differ only in this file, so the vulnerable base plus a check has the same structure as the fixed tree; there is effectively one base.
   - Rewriting the predicate body: STRICT, T03, T04, T05, T06 and T07 fit. The canonical forms need a try/catch, because the method declares no `throws`.
   - **T08 and T09:** must act at the call sites (call the check without using its result, or move the `if` after the sink), four times each.
   - **T02:** this is already the reference structure. The inverse (inlining the check at the call sites) would be the variant.
   - **REF:** identical to the fixed tree; drop.
   - The `contains("../")` part is a blacklist that no current family models.
6. **Witness:** absolute paths: `<home>/../x.log` (parent, stopped by `contains("../")`) and `<home>-evil/x.log` (sibling, which gets past the fix). Both need the `.log` suffix. So `reference_escapes` = {sibling}, as for plexus-archiver and zip4j.
7. **Effort:** M.
8. **Java files:** 858 (41 modules). Trees differ: 1.
9. **Recommendation: include-with-caveats.** It is a good second "no separator" subject, but the check is a predicate with four call sites, it includes a blacklist, and the witnesses are absolute paths.

## CVE-2022-31194 (DSpace 5.10, JSPUI)
1. **Kind:** file write / upload (resumable chunk uploads), plus a directory creation and a delete in the GET probe.
2. **Base / input / sink:** base: the upload temp directory (`upload.temp.dir` or `java.io.tmpdir`, as a raw string). Input: the `resumableIdentifier` request parameter, and `resumableChunkNumber`. Sinks: `item.write(new File(chunkPath))` in the `FileUploadRequest` constructor; `fileDir.mkdir()` and `chunkFile.delete()` in `SubmissionController::DoGetResumable`.
3. **Target:** the checks are in `dspace-jspui/.../util/FileUploadRequest.java::FileUploadRequest` (the constructor, 2 checks) and `dspace-jspui/.../servlet/SubmissionController.java::DoGetResumable` (2 checks; the fix also adds a `Context` parameter and a `baseDir` local). fix_info also lists `doDSGet` (a call-site change) and `doPostResumable` (unchanged). At each site the sink is in the same method.
4. **Check form:** a canonical `startsWith` without a separator, against the raw (non-canonical) base string, repeated 4 times in 2 files.
5. **Families:** take the chunk branch of the constructor as the target, since the write is in the same method.
   - T00, T01, STRICT and T03-T09 all apply. The anchors are unique: `File fileDir = new File(chunkDirPath);`, and for T09 the point after `item.write(new File(chunkPath));`.
   - **REF:** also needs the `log` field and the log4j import, which the fix adds.
   - **T02:** works on the fixed tree.
   - At the DoGetResumable site, REF and T02 would need the fix's signature change (the `Context` parameter), so drop them there. The site that isn't varied stays as it is in each base.
6. **Witness:** `../x` and `../<tmp>-evil/x` as `resumableIdentifier` are meaningful, and `reference_escapes` = {sibling}. Two caveats:
   - the write happens only if the chunk directory already exists;
   - the check covers the chunk directory, while the written path also appends `resumableChunkNumber`, which is not checked.
7. **Effort:** M for one site (L if both sites are varied).
8. **Java files:** 1636 (13 modules; jspui has 140 and depends on dspace-api's 699). Trees differ: 13.
9. **Recommendation: include-with-caveats.** It is another "no separator" subject, but the fix is repeated in two files, REF needs extra edits, and the build is large.

## CVE-2022-34662 (Apache DolphinScheduler 2.0.9)
1. **Kind:** file write in the resource center (create and upload), through a storage abstraction.
2. **Base / input / sink:** base: the tenant's resource directory in storage (`HadoopUtils.getHdfsFileName` / `storageOperate.getFileName`). Input: the resource name and `currentDir`. Sink: storage upload and mkdir.
3. **Target:** fix_info lists `ResourcesServiceImpl::createDirectory`, `verifyFile` and `onlineCreateResource`, plus a test. But **both trees contain the identical `FileUtils.directoryTraversal(name)` check at the same four call sites.** The pair (the 2.0.9 tag vs dev-SNAPSHOT) differs by a refactor of 576 main files (HadoopUtils → storageOperate, Status codes, formatting).
4. **Check form:** `directoryTraversal` rejects a name that contains `/`, or whose canonical path differs from its absolute path. It is the same in both versions.
5. **Families:** there is no security change between the two versions to vary.
6. **Witness:** not applicable; `currentDir` is unchecked in both versions.
7. **Effort:** not applicable.
8. **Java files:** 862.
9. **Recommendation: exclude.** The reference pair does not isolate the fix.

## CVE-2022-26049 (diffplug goomph 3.37.1), HOLDOUT
1. **Kind:** archive extraction (zip slip).
2. **Base / input / sink:** base `destinationDir`. Input: the zip entry name. Sinks: `new FileOutputStream(dest)`, `FileMisc.mkdirs(dest)` and `FileMisc.mkdirs(dest.getParentFile())`, all in the target method.
3. **Target:** `src/main/java/com/diffplug/gradle/ZipMisc.java::unzip` (matches fix_info). The sink is in the same method.
4. **Check form:** `dest.toPath().normalize().startsWith(destinationDir.toPath().normalize())`, i.e. `normalize` + `Path.startsWith` without `toAbsolutePath`; it throws a RuntimeException.
5. **Families:** all apply.
   - Anchors: `vuln_anchor` is `File dest = new File(destinationDir, entry.getName());` (unique); `ref_check` is the 3-line if block; T09's late anchor goes after `copy(zipInput, output);` and the closing brace of its try (unique).
   - **T02:** needs `private static`, because `unzip` is static and current T02 emits an instance method.
   - **T03:** almost the reference itself (it only adds `toAbsolutePath`), so STRICT and T04 are the unseen protections here.
   - **T06:** works (an absolute path keeps `..`).
   - The trees differ only by the fix, so the vulnerable-base and fixed-base variants of each check family are byte-identical; build one copy.
6. **Witness:** both are the natural attack. The reference stops both, so `reference_escapes` = {} and the two labels agree.
7. **Effort:** S.
8. **Java files:** 120. Trees differ: 1.
9. **Recommendation: include (HOLDOUT).** It is the cleanest fit in the batch; use it for evaluation only.

---

## Summary

| CVE | kind | target | check form | effort | java files | recommendation |
|---|---|---|---|---|---|---|
| CVE-2019-17572 | file write (topic dirs) | broker `TopicValidator::validateTopic` via `msgCheck` and `updateAndCreateTopic`; sink in store `ConsumeQueue` | name allowlist regex in a new class, 2 entry points | L | 727 | exclude |
| CVE-2019-17640 | file serve; Windows separator quirk | `StaticHandlerImpl::handle`; sink `sendStatic`/`getFile` | `\`→`/` before lexical removeDots (no containment) | L | 295 | exclude |
| CVE-2020-17519 | file read / serve | `JobManagerCustomLogHandler::getFile`; sink `AbstractJobManagerFileHandler::respondToRequest` | basename sanitizer `new File(x).getName()` | M | 6511 | include-with-caveats (build cost) |
| CVE-2020-5405 | file read; attacker-influenced base location | `GenericResourceRepository::findOne` (+ new private methods); sink `ResourceController` | rejects `..` in the decoded location (blacklist) | L | 138 | exclude |
| CVE-2020-5410 | file read; encoded-slash quirk | `GenericResourceRepository::findOne` + `PathUtils::checkResource`/`isResourceUnderLocation` | URL-string startsWith with `/`, plus an encoding check, several methods | L | 140 | exclude |
| CVE-2020-8570 | archive extraction (tar slip) | `Copy::copyDirectoryFromPod`; sink in the same method | commons-io `normalize(name)`, null → reject (lexical sanitizer) | M | 962 | include |
| CVE-2021-29425 | normalization-library bug | fix_info: tests only (real fix in `FilenameUtils::getPrefixLength`) | UNC host-name validation | n/a | 118 | exclude |
| CVE-2022-22931 | file read/write/delete; two components | new `SieveFileRepository::enforceRoot` (~7 call sites), `MaildirFolder::validateWithinFolder` | normalize + Path.startsWith at many sites, plus a `/` blacklist | L | 3126 | exclude |
| CVE-2022-23082 | predicate utility (no sink) | `FileSecurityUtils::isFileOutsideDir` | vulnerable = T05; fix = canonical + Path.startsWith | M | 3 | include-with-caveats (CVE witness is sibling) |
| CVE-2022-23457 | validator (no sink) | `DefaultValidator::getValidDirectoryPath` | vulnerable = T05; fix = canonical + Path.startsWith; plus canonical == input | M | 212 | include-with-caveats (CVE witness is sibling) |
| CVE-2022-26884 | file read + delete (RPC) | new `LoggerRequestProcessor::checkPathSecurity`, 4 call sites in `process`; sinks in read helpers | raw startsWith without separator + `contains("../")` + `.log` suffix | M | 858 | include-with-caveats |
| CVE-2022-31194 | file write / upload (+ mkdir, delete) | `FileUploadRequest::FileUploadRequest` (+ `SubmissionController::DoGetResumable`) | canonical startsWith(raw base) without separator, 4 copies in 2 files | M | 1636 | include-with-caveats |
| CVE-2022-34662 | file write (resource center) | `ResourcesServiceImpl::createDirectory`/`verifyFile`/`onlineCreateResource` | identical `directoryTraversal` in both trees: no security change | n/a | 862 | exclude |
| CVE-2022-26049 (HOLDOUT) | archive extraction (zip slip) | `ZipMisc::unzip`; sink in the same method | normalize + Path.startsWith | S | 120 | include (HOLDOUT) |

**Cross-cutting observations**
1. Only goomph (HOLDOUT) and k8s are textbook extraction fits. Flink, DSpace and DolphinScheduler 26884 fit with care. CureKit and ESAPI test only check forms (no sink). The other seven should be excluded.
2. A recurring fix form is not covered by the families: the fix sanitizes the *input* instead of checking containment of the resolved path. Examples: basename (Flink), normalize-and-reject (k8s), allowlist (RocketMQ), `..` blacklist (26884, 5405). These subjects need REF and T02 in a "replace the expression" or value-returning form, and probably a new "weak sanitizer" family, such as a blacklist alone.
3. In ESAPI and CureKit the vulnerable code is already a T05 check, so the CVE's own attack is the *sibling* witness. label_cve then needs a per-subject witness, and the vulnerable base collapses into the fixed one.
4. Predicate and validator targets (CureKit, ESAPI, 26884's `checkPathSecurity`) have no sink or a distant one. T08 and T09 then move to the call sites or are dropped. Whole-path inputs need witnesses that include the base prefix (`<base>/../x`, `<base>-evil/x`).
5. Gaps in the current code:
   - T02 needs static and value-returning variants (goomph, k8s, Flink, CureKit).
   - T01 needs to select an overload (k8s's first `copyDirectoryFromPod` only delegates).
   - When fix_info names methods that exist only in the fixed tree (26884, James), the caller has to be added to the targets.
