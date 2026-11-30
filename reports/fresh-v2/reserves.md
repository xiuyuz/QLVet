# Fresh cohort for D-085: reserve candidates

**Ruling (D-085's amendment of 24 Nov 17:53, 6e5876f).** RDF4J CVE-2018-20227 is ineligible: its write is in another
method (`IOUtil.writeStream`), as hutool's was. The reserves, in order, are JMRI CVE-2025-14311, PDFBox CVE-2026-23907
and SW360 CVE-2026-79653. The search's proposal follows unchanged.

**Status.** A proposal for the coordinator, 24 Nov 2026, 17:52 SGT, under the reserve rule of D-085's amendment of
17:20 (stage6 c3d4d03; first cited here as 17:40). It was not committed when written; 6e5876f committed it. Machine-readable copy: `reserves.json` (same folder).

**Key finding.** The search found four reserves that meet D-075's rule, each with a caveat. JMRI fits the rule best but is very large. PDFBox builds best but its fix also
touches a second method, and D-075 has read a later fix of the same method. SW360 lacks its generated Thrift sources,
and RDF4J writes through a project helper. In CVE order:

| # | CVE | Project, repository | Fix commit | Fix method | Check, and the write it protects | Build | Versions (vulnerable → fixed) | Verdict | Confidence |
|---|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2018-20227 | Eclipse RDF4J, `eclipse-rdf4j/rdf4j` | [099482e](https://github.com/eclipse-rdf4j/rdf4j/commit/099482e52f070a3d74e5ad368cff59c91e9b4f8a) (2.4.x backport of NVD's [df15a4d](https://github.com/eclipse-rdf4j/rdf4j/commit/df15a4d7a8f2789c043b27c9eafe1b30316cfa79)) | `ZipUtil.writeEntry(ZipFile, ZipEntry, File)` | canonical `Path.startsWith` of the entry file against the canonical destination, else throw; protects `mkdirs` and `IOUtil.writeStream(in, outFile)`, a project helper that opens the `FileOutputStream` | Maven; module `util` needs only slf4j; Maven Central | 2.4.2 → 2.4.3 | eligible with caveats | medium-low |
| 2 | CVE-2025-14311 | JMRI, `JMRI/JMRI` | [eda873b](https://github.com/JMRI/JMRI/commit/eda873be10c3adf1c56db49cd3934d76584f5fe4) (pull request 14340) | `UnzipFileClass.unzipFunction(File, InputStream)` | `file.toPath().normalize().startsWith(directory.toPath().normalize())`, else throw; protects `new FileOutputStream(file)` and `mkdirs` | Ant and Maven; 6,351 files in `java/src`; some dependencies on JitPack, JogAmp or in `lib/` | v5.13.2 → v5.13.3 | eligible with caveats | medium |
| 3 | CVE-2026-23907 | Apache PDFBox, `apache/pdfbox` (examples module) | [2ea9b30](https://github.com/apache/pdfbox/commit/2ea9b30836133103de49b40d9850fe8e95357dd3) (3.0 branch; 2.0 branch cc70a5c) | `ExtractEmbeddedFiles.extractFile(String, PDEmbeddedFile, String)` | the parent folder's canonical path must start with the canonical PDF folder (no separator), else skip; protects `mkdirs` and `new FileOutputStream(file)` | Maven; examples module (93 files); Maven Central | 3.0.6 → 3.0.7 (or 2.0.35 → 2.0.36) | eligible with caveats | medium |
| 4 | CVE-2026-79653 | Eclipse SW360, `eclipse-sw360/sw360` | [166169c](https://github.com/eclipse-sw360/sw360/commit/166169c7a2bb7810a55dc982fc078a514abe16d4) (pull request 4517) | `DatabaseHandlerUtil.prepareFileHandlerRunnable(InputStream, String, String, String, String)` | `outputFilePath.normalize().startsWith(outputDir.normalize())`, else throw; protects `Files.createFile` and `Files.newOutputStream` | Maven; 834 hand-written files plus classes generated from 30 Thrift files | sw360-20.0.0 → sw360-20.0.1 | eligible with caveats | medium-low |

None is in QLCoder's dataset, named in D-075, on Snyk's 2018 Zip Slip list, in a group or repository of the library
sources or the paper holdout, among Stage 6's or the fresh queue's projects, or mentioned in the repository's
records (PDFBox appears only through D-075's rejected CVE-2026-33929, below). `reserves.json` has draft
`project_info` and `fix_info` rows for each.

**What was not done.** No QLCoder run, label chain, CodeQL job or other model CLI was run on any CVE. No held-out
label specification, label file or labelled program was opened. Web requests used the generic client name
`lwt-research-client`.

## 1. The reserves

### 1.1 CVE-2018-20227, Eclipse RDF4J (eligible with caveats; confidence medium-low)
- **Advisory.** NVD published 2018-12-19 (CWE-22 from NVD); GHSA-x3cr-x949-h5jv. RDF4J 2.4.2 extracts ZIP entries
  with `../` in their names.
- **Commits.** NVD links the develop commit `df15a4d7a8f2789c043b27c9eafe1b30316cfa79` (in 2.5.0), whose release
  lineage has no earlier tag. The proposal uses its backport to the 2.4.x branch,
  `099482e52f070a3d74e5ad368cff59c91e9b4f8a` ("Backport fix for zip traversal from develop", in 2.4.3); buggy commit
  `fb5616eba155e00ded835bb547a13028477f7df2`.
- **Fix method (2.4.x fix commit).** `util/src/main/java/org/eclipse/rdf4j/common/io/ZipUtil.java`, class `ZipUtil`
  22–117, `writeEntry` 97–116. Right after `File outFile = new File(destDir, entry.getName())`, it adds
  `if (!outFile.getCanonicalFile().toPath().startsWith(destDir.getCanonicalFile().toPath())) throw new IOException(...)`.
  Then `outFile.mkdirs()` for directories, or `outFile.getParentFile().mkdirs()` and `IOUtil.writeStream(in, outFile)`.
- **Build.** Maven, 1,231 Java files at 2.4.3; the `util` module depends on slf4j-api only. Maven Central.
- **Versions.** 2.4.2 (2018-11-27; `ZipUtil.java` identical to the buggy commit's) → 2.4.3 (2019-01-19).
- **Groups.** Own origin: GitHub issue 1210, filed by an RDF4J committer; NVD cites only the issue and the commit, and
  RDF4J is not on Snyk's 2018 list.
- **Caveats.**
  - The file write goes through the project's helper `IOUtil.writeStream` (same module), which opens the
    `FileOutputStream`; the method's own JDK operations are the `mkdirs` calls. D-075 rejected Vaadin partly for a
    write in a project helper. A one-edit twin can still move or break the check around the helper call.
  - Both fix commits touch other methods. The backport rewrites `extract(File, File)` with try-with-resources, and
    the develop commit reformats several signatures. The develop commit's check compares with the non-canonical
    `destDir.toPath()`.

### 1.2 CVE-2025-14311, JMRI (eligible with caveats; confidence medium)
- **Advisory.** NVD published 2025-12-09; assigned by GovTech CSG Singapore, whose CWE-22 is the only one on the
  record. That most likely kept it out of D-075's NVD query (see §2, point 4). No GitHub advisory.
- **Commits.** Fix `eda873be10c3adf1c56db49cd3934d76584f5fe4` (pull request 14340 by an outside contributor, merged
  as e59ac15); buggy commit `a911cacdaa7d728ffc18195580c7f143ff080fc8`. Six added lines, in this method only.
- **Fix method.** `java/src/jmri/util/UnzipFileClass.java`, class `UnzipFileClass` 17–106,
  `unzipFunction(File directory, InputStream input)` 41–103. After `File file = new File(destinationFolder +
  File.separator + entryName)` it throws `IOException("Zip Slip vulnerability detected: ...")` unless
  `file.toPath().normalize().startsWith(directory.toPath().normalize())`. Then `newDir.mkdirs()` for directories or
  `new FileOutputStream(file)` for files, in the same loop.
- **Build.** Ant (`build.xml`) and Maven (`pom.xml`, 110 dependencies). The POM lists Maven Central, JitPack and
  JogAmp's repository, and the tree carries `lib/` jars. 6,351 Java files in `java/src`, 11,460 in all. The target
  file imports only JDK classes.
- **Versions.** v5.13.2 (2025-07-12; an ancestor of the buggy commit, the file identical) → v5.13.3 (2025-08-08).
- **Groups.** Own origin, a GovTech-coordinated disclosure. The same batch produced Robocode CVE-2025-14306, which
  D-075 rejected; the others in the batch are C (IronOS) and Android (JoyConDroid).
- **Shared template.** The check is CodeQL's recommended Zip Slip guard (normalize, then `Path.startsWith`), the same
  form as the 2022 automated campaign's in Widoco, jLEMS and QTIWorks, from a different author.
- **Caveats.**
  - Very large: each variant database rebuilds about 11k files, the cost the triage flagged for Flink.
  - The module will not compile whole from Maven Central jars alone, so variants would rely on the inherited-error
    rule, as goomph's did.
  - Two `unzipFunction` overloads, and the first, `(String, String)`, is a forwarder: Kubernetes' renaming problem
    (EX-005).

### 1.3 CVE-2026-23907, Apache PDFBox examples (eligible with caveats; confidence medium)
- **Advisory.** NVD published 2026-03-10 (Apache CNA); GHSA-jjwr-xmw6-gf78. The `ExtractEmbeddedFiles` example writes
  embedded files under names taken from the PDF.
- **Commits.** Fix `2ea9b30836133103de49b40d9850fe8e95357dd3` on the 3.0 branch (PDFBOX-5660, "skip different
  directory", 2026-01-20); the same change is cc70a5ced3 on 2.0 and 1033d94a58 on trunk. Buggy commit
  `cc9146b2692e8138247ac664b10fa7712e6da62d`. The commit the advisory links (b028eafd, "use more accurate names") is
  a refactor four days earlier.
- **Fix method.** `examples/src/main/java/org/apache/pdfbox/examples/pdmodel/ExtractEmbeddedFiles.java`, class
  `ExtractEmbeddedFiles` 42–196, `extractFile` 139–160. With `file = new File(directoryPath, filename)` and
  `parentDir = file.getParentFile()`, it adds `if (!parentDir.getCanonicalPath().startsWith(directoryPath)) { ...;
  return; }`. Then `parentDir.mkdirs()` and `new FileOutputStream(file)`. The same commit changes one line in `main`,
  which now passes the canonical folder.
- **Build.** Maven; the examples module has 93 files, and its dependencies (PDFBox modules, BouncyCastle, Lucene, Ant,
  log4j and others) are on Maven Central at release versions. The buggy commit itself is version 3.0.7-SNAPSHOT.
- **Versions.** 3.0.6 (2025-10-13) → 3.0.7 (2026-03-06); or 2.0.35 → 2.0.36. PDFBox tags are maven-release
  "copy for tag" commits outside the branch, and the PDFBOX-5660 refactors lie between 3.0.6 and the buggy commit.
  3.0.7 predates the later fix (CVE-2026-33929, in 3.0.8).
- **Groups.** Own origin. Suggested groups: `pdfbox-2026`, `pdfbox`.
- **Shared template.** A canonical String `startsWith` without a separator: the partial-path form of hutool's and
  zt-zip's fixed checks (zt-zip is a library source; the code is unrelated).
- **Caveats.**
  - D-075 rejected CVE-2026-33929, the later fix of this same method, which changes this CVE's check. The project
    read that fix's diff, so this method's code is not wholly new to it.
  - Two methods change: the check in `extractFile` and the canonical folder in `main`.
  - No separator, so the sibling witness gets through the fixed check (reference escapes the sibling), as in
    plexus-archiver.
  - Example code in the examples module.

### 1.4 CVE-2026-79653, Eclipse SW360 (eligible with caveats; confidence medium-low)
- **Advisory.** NVD published 2026-08-27 (Eclipse CNA); Eclipse vulnerability report 765. With the file-system
  attachment store enabled, an uploaded attachment's name chooses where it is written.
- **Commits.** Fix `166169c7a2bb7810a55dc982fc078a514abe16d4` on releases/20 (pull request 4517); the same fix is
  77c88eff on releases/20.1 and 80c7d8ee on main. Buggy commit `98e39a3a35c9d58d0102e35a870ee12c5438cdfc`, the
  sw360-20.0.0 release commit itself.
- **Fix method.** `backend/common/src/main/java/org/eclipse/sw360/datahandler/db/DatabaseHandlerUtil.java`, class
  `DatabaseHandlerUtil` 139–1127, `prepareFileHandlerRunnable(InputStream content, String userEmail, String
  documentId, String attachmentId, String fileName)` 979–1010. Inside the returned lambda, after
  `outputFilePath = outputDir.resolve(Paths.get(fileName))`, it throws unless
  `outputFilePath.normalize().startsWith(outputDir.normalize())`. Then `Files.createDirectories`, `Files.createFile`
  and `Files.newOutputStream(outputFilePath, WRITE)`. The fix also corrects `Files.exists(outputFile)` to
  `Files.exists(outputFilePath)` in the same method.
- **Build.** Maven; 834 hand-written Java files plus classes generated from 30 Thrift files (the Thrift 0.20
  compiler is needed). The Maven dependencies, libthrift included, are on Maven Central.
- **Versions.** sw360-20.0.0 (2026-03-25) → sw360-20.0.1 (2026-08-21); or sw360-20.1.0 → sw360-20.1.1.
- **Groups.** Own origin. Suggested groups: `sw360-2026`, `sw360`.
- **Caveats.**
  - The generated Thrift classes are not in the source tree, so neither the module nor its variants compile whole,
    and the buildless databases lack those types. The target method itself uses only JDK calls and SW360's own
    configuration helpers.
  - The check and the write sit in a lambda inside the fix method. CodeQL models a lambda as its own callable, but
    the fix method's line span covers it.
  - The attachment store is off by default.

## 2. Points for the coordinator
1. **Confidence, in one line each.**
   - JMRI: the rule fit is clean; the risks are cost and build.
   - PDFBox: the build is easy; the fix spans two methods, and the method is half-seen through D-075.
   - SW360: the rule fit is clean; the risk is the missing generated sources.
   - RDF4J: the build is easy; the write goes through a helper.
   If the coordinator wants an order by fit rather than by CVE, it would be JMRI, PDFBox, SW360, RDF4J; the rule says
   CVE order.
2. **Near misses that a looser rule would admit.**
   - Apache Wicket CVE-2026-43975 (a containment check before `FileOutputStream` in `save`, but `getFile` and a new
     helper change too).
   - XWiki CVE-2026-48047 (a canonical check before `FileOutputStream` in `copyResourceFromJAR`, plus a second check
     in `processCSSfile`).
   - OpenMRS CVE-2026-40076 (a resolved-path check in `startModule`, but on WEB-INF, three levels above the write's
     folder, so the frozen witnesses give no contrast).
   - MCPMappingViewer CVE-2022-4494 (from the first search: a rule-shaped fix, but no tagged fixed version, and Gradle).
3. **A gap in the first search, closed here.** The first search's pass over GitHub's advisories selected by CVE year,
   not NVD publication date. It therefore skipped Crafter Studio CVE-2017-15681, published by NVD in 2020. It has no
   linked fix commit, so it would have been dropped anyway. The first search's NVD queries (CWE-22 plus six keywords)
   were also checked against the yearly feeds: they missed 123 records of 2019–2022 that carry a path-traversal CWE the
   API filter did not match (mostly a CWE-22 from the CNA only) and none of the keywords. 25 of them link a GitHub fix; the Java ones are IcedTea-Web
   CVE-2019-10182, Armeria CVE-2021-43795, XWiki CVE-2022-23620 and OpenMRS CVE-2022-23612, none eligible (§3.3; the
   first search's record for the other two).
4. **Why D-075 most likely missed JMRI.** Its CWE-22 comes only from the CNA, as Widoco's did. NVD's API filter on
   CWE-22, which D-075's NVD count (984 records) suggests it used, does not return such records: this search checked
   that on Widoco's record and on JMRI's (no result for 9 Dec 2025, the day JMRI and Robocode were published). This search used the yearly NVD feeds and every CWE source, which also covers 2026 in full.

## 3. The search
**Window and time.** CVEs published from 2023 to 24 Nov 2026 that D-075 did not name (91 CVE ids, its accepted and
rejected lists, slash suffixes expanded), and CVEs published before 2019 outside the 2018 Zip Slip group (Snyk's list,
records citing the disclosure, and the library sources' relatives). The search ran 17:21 to 17:52 SGT, about 30 of
the 120 minutes allowed, and stopped when every source below had been read.

**Rule applied.** As for the queue (D-075): a public fix commit that adds a check on the resolved path before a JDK
file write, in one method; tagged vulnerable and fixed versions; a build resolving from Maven Central preferred.
Excluded: QLCoder's replication CVEs, the groups and repositories of the library sources and the paper holdout,
D-075's named candidates, the fresh queue's and Stage 6's projects, blacklists, decoders, validators and fixes spread
over several methods.

### 3.1 Sources and queries
1. **NVD's yearly JSON 2.0 feeds** (`nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz`, 2002 to 2026, fetched
   17:22, 251 MB). Kept: 22,182 records with a path-traversal CWE (CWE-22 to CWE-40, from any source) or path or
   archive words.
   - 2023–2026: 8,512 not named by D-075 with a path-traversal CWE or a path-traversal phrase; 1,857 link a GitHub
     commit or pull request; 1,333 after removing descriptions that name another ecosystem. A first filter wrongly
     dropped descriptions containing the word "go"; 103 records were recovered and read.
   - Before 2019: 4,843 with a path-traversal CWE or phrase; 134 link a GitHub commit or pull request.
2. **Every linked fix.** 2,124 patches requested, 1,875 retrieved. GitHub rate-limited the rest; the ones in
   repositories that might be Java were fetched again slowly through `patch-diff.githubusercontent.com`. 108 patches
   touch Java, in 67 repositories; each was screened for added containment checks and write calls, and the plausible
   ones were read in full. 16 more fixes were fetched from advisory references by hand.
3. **GitHub's reviewed Maven advisories** (the OSV export of the first search). Path-traversal CWE or wording: for
   2023 or later, 89 others besides 53 named by D-075, 26 Jenkins and 13 in QLCoder's dataset; before 2019, 64 others,
   10 Jenkins, 12 in QLCoder's dataset and 3 named by D-075.
4. **Records without a fix link** were read by description: 78 Java write-type records from 2023 on and 84 from
   before 2019. Fixes were traced in repository histories or advisory pages for PDFBox, OpenMRS, Spring AI, efw4.X,
   kkFileView, Dinky, PublicCMS, AdvancedBackups and Camel mail, and the finalists' branches and tags were checked
   (RDF4J's 2.4.x backport, SW360's release branches, JMRI's tags). The histories of bolo-solo, HummerRisk and
   Scada-LTS show no fix, and shio's none that can be identified. IoTDB, Camel storage, XWiki, GeoServer and Ignite
   were read through their linked commits.
5. **Checks** against Snyk's Zip Slip list, `configs/split.yaml`, upstream's `project_info.csv`, D-075's lists, and a
   grep of the stage6, `lwt-s6-extra` and `lwt-s6-extra-dev` checkouts.

### 3.2 Funnel
- 123 CVEs were read individually: 4 fit the rule with caveats, and 119 were dropped (§3.3).
- Not read individually: Jenkins (builds resolve from `repo.jenkins-ci.org`); D-075's named CVEs; records whose
  descriptions or patches name another ecosystem; records with no fix and no Java signal.

### 3.3 Dropped candidates read individually

| CVE | Project | Seen in | Why dropped |
|---|---|---|---|
| CVE-2023-24057 | HL7 FHIR core | GHSA (QLCoder dataset) | fix spread over 26 files |
| CVE-2023-28465 | HL7 FHIR core | GHSA (QLCoder dataset) | a bypass of CVE-2023-24057's checks; changes existing checks |
| CVE-2023-35946 | Gradle | NVD | Gradle's own build |
| CVE-2023-38702 | Knowage | NVD, GHSA advisory | no fix commit linked; very large |
| CVE-2023-4759 | Eclipse JGit | GHSA | symlink and case-insensitive overwrite, not containment |
| CVE-2023-48299 | TorchServe | NVD | the Java frontend builds with Gradle |
| CVE-2023-50164 | Apache Struts | GHSA, NVD | upload parameter handling, not a resolved-path check |
| CVE-2023-51444 | GeoServer | GHSA | validation added to the Files and URIs helpers |
| CVE-2024-1961 | ModelDB | NVD (huntr) | no fix commit linked |
| CVE-2024-24809 | Traccar | NVD | Gradle |
| CVE-2024-39118 | AdvancedBackups | NVD | Minecraft mod, Gradle; the fix rewrites the whole file |
| CVE-2024-45309 | OneDev | NVD | 10 files |
| CVE-2024-56321, CVE-2024-56324 | GoCD | NVD | Gradle |
| CVE-2024-6854, CVE-2024-8616 | H2O | GHSA | Gradle |
| CVE-2025-13791 | Scada-LTS | NVD (VulDB) | no fix in the repository's history |
| CVE-2025-23011 | Fedora Repository 3.8.1 | NVD | no fix (end of life) |
| CVE-2025-24961 | S3Proxy | GHSA, NVD (QLCoder dataset) | the check is a new helper (checkValidPath) used by many methods |
| CVE-2025-27101 | OBiBa Opal | NVD | a parent/child folder check, not containment |
| CVE-2025-29213 | JeeWMS | NVD | no fix commit |
| CVE-2025-32779 | E.D.D.I | NVD | the fix rewrites RestImportService and ZipArchive |
| CVE-2025-48977 | Apache Ignite | GHSA | read (log files) |
| CVE-2025-52465 | GeoServer | GHSA | not inspected further: very large, and GeoTools comes from OSGeo's repository |
| CVE-2025-55017 | Apache IoTDB | GHSA | the check is a new helper (getSnapshotPath) used by three methods |
| CVE-2025-64152 | Apache IoTDB | GHSA | a parameter validator |
| CVE-2025-65897 | zdh_web | NVD | 13 files |
| CVE-2025-66480 | Wildfire IM | NVD | basename sanitizer |
| CVE-2025-8343 | shio | NVD (VulDB) | no identifiable fix commit |
| CVE-2026-101862 | EUSurvey | NVD | UUID validator |
| CVE-2026-103412 | Apache Camel Karavan | NVD | a PathUtils helper used across several files |
| CVE-2026-105834 | Rundeck | NVD | Gradle |
| CVE-2026-119342 | Stirling-PDF | NVD | Gradle |
| CVE-2026-120324 | Aklivity Zilla | NVD (VulDB) | 13 files |
| CVE-2026-124326, CVE-2026-124572 | Dinky | NVD (VulDB) | the upload moved into a new helper class; the write goes through Hutool |
| CVE-2026-124329 | FlowCI | NVD (VulDB) | no fix commit |
| CVE-2026-124509 | Floci | NVD (VulDB) | bucket-name validator |
| CVE-2026-134806 | Opencast | NVD | 20 files |
| CVE-2026-15326 | Halo | NVD (VulDB) | Gradle |
| CVE-2026-15687 | Kubernetes Java client | NVD | the project of a course holdout (CVE-2020-8570) |
| CVE-2026-1810 | bolo-solo | NVD (VulDB) | no fix in the repository's history |
| CVE-2026-19761 | DTStack Taier | NVD (VulDB) | file-name blacklist and a helper |
| CVE-2026-19763 | DTStack Taier | NVD (VulDB) | delete |
| CVE-2026-2818 | Spring Data Geode | NVD | Windows only; a commercial fix |
| CVE-2026-3067 | HummerRisk | NVD (VulDB) | no fix in the repository's history |
| CVE-2026-3188 | sz-boot-parent | NVD (VulDB) | 6 files |
| CVE-2026-32310 | Cryptomator | NVD | the path input is replaced by a constant |
| CVE-2026-36767 | Shopizer | GHSA | issue only |
| CVE-2026-40075 | OpenMRS | GHSA | read (ModuleResourcesServlet) |
| CVE-2026-40076 | OpenMRS | GHSA | the check in startModule tests WEB-INF, three levels above the write's folder, so the frozen witnesses stay inside the checked base in both versions (no contrast; the EX-010 risk); it also replaces an earlier name check |
| CVE-2026-40987 | Spring Integration | GHSA | Gradle; no fix commit linked |
| CVE-2026-41863 | Spring AI | GHSA | the check is a new helper (resolveSafeChildPath) with validators |
| CVE-2026-43975 | Apache Wicket | GHSA, NVD | checks added to two methods (save and getFile) plus a new helper |
| CVE-2026-44257 | efw4.X | NVD, GHSA advisory | `indexOf("..")` blacklist |
| CVE-2026-45419, CVE-2026-45533 | DataEase | NVD | no resolved-path check in the fix (screen) |
| CVE-2026-47754 | Metacat | NVD | 164 files |
| CVE-2026-47862 | Spring Integration ZipTransformer | NVD | Gradle; no fix commit linked |
| CVE-2026-48047 | XWiki webjars | GHSA, NVD | checks in two methods (copyResourceFromJAR and processCSSfile); XWiki's artifacts come from its own repository |
| CVE-2026-54077 | ArcadeDB | NVD | read and SSRF |
| CVE-2026-54617 | GravitLauncher | NVD | read |
| CVE-2026-54684 | jadx | NVD | Gradle |
| CVE-2026-55449, CVE-2026-63663 | CloudBeaver | NVD | a read (file stream into a cell) with a UUID validator; OSGi/Tycho build |
| CVE-2026-55631 | DataEase | NVD | validators and helpers across several methods |
| CVE-2026-55760, CVE-2026-63490 | Handlebars.java | GHSA, NVD | reads |
| CVE-2026-55846, CVE-2026-33166 | Allure 2 | GHSA, NVD | reads; Gradle |
| CVE-2026-60093, CVE-2026-66906 | Apache Camel Azure storage | GHSA | the check is a new helper (resolveWithinDirectory), in two components |
| CVE-2026-66907 | Apache Camel Google Storage | GHSA | the check is a helper in a new class |
| CVE-2026-6620 | sonic-server | NVD (VulDB) | no fix commit |
| CVE-2026-63483 | X-Road | NVD | Gradle |
| CVE-2026-63499 | zt-zip | GHSA, NVD | a library source's repository |
| CVE-2026-68509 | FairEmail | NVD | Android |
| CVE-2026-73244, CVE-2026-95140 | kkFileView | NVD | a read (directory listing); helpers and validators across methods |
| CVE-2026-7411, CVE-2026-57898 | Eclipse BaSyx | GHSA, NVD | no fix commit linked |
| CVE-2026-79983, -79984, -79985, -79986 | Apache Camel FTP, SFTP, SMB, Azure Files | NVD | one pull request across four components |
| CVE-2026-82428 | Apache Storm | NVD | blob-key derivation, not a check |
| CVE-2026-95628, CVE-2026-95629 | Apache Camel Docling | NVD | argument validator |
| CVE-2024-37902, CVE-2026-129266 | Deep Java Library | GHSA, NVD | the project of a course holdout (CVE-2025-0851) |
| CVE-2024-23833 | OpenRefine | GHSA, NVD | a D-075 extra-target project |
| CVE-2025-1584 | Solon | GHSA (QLCoder dataset) | a D-075 extra-target project |
| CVE-2025-53622, CVE-2026-49831, -49832, -49833 | DSpace | GHSA, NVD | the paper holdout's repository |
| CVE-2019-10182 | IcedTea-Web | NVD feed (CNA-only CWE-22) | cache paths containing `..` are hashed (blacklist) |
| CVE-2022-23612 | OpenMRS | NVD feed (CNA-only CWE-22) | read (static files in StartupFilter) |
| CVE-2009-2693 | Apache Tomcat | GHSA | fix spread over WebappClassLoader, ContextConfig and ExpandWar |
| CVE-2013-2186 | Commons FileUpload | GHSA | null-byte validation |
| CVE-2014-8114 | UberFire | GHSA | a 7-file refactor |
| CVE-2015-1830 | Apache ActiveMQ | GHSA, NVD | Windows only |
| CVE-2016-0709 | Apache Jetspeed | NVD | no public git history found (no GitHub mirror) |
| CVE-2016-0784 | Apache OpenMeetings | GHSA, NVD | the check is a new helper (validate) within a large refactor |
| CVE-2016-5725 | JSch | GHSA, NVD | Windows only |
| CVE-2017-15681 | Crafter Studio | GHSA (NVD-published 2020) | no fix commit linked; it falls in the first search's window but was filtered out there by its CVE year |
| CVE-2018-10862 | WildFly Core | GHSA, NVD | NVD cites Snyk's Zip Slip disclosure (zip-slip-2018) |
| CVE-2018-1261, CVE-2018-1263, CVE-2018-8008, CVE-2018-8009, CVE-2018-11762, CVE-2018-12036 | spring-integration-zip, Storm, Hadoop, Tika, Dependency-Check | GHSA, NVD | Snyk's 2018 Zip Slip list (zip-slip-2018) |
| CVE-2018-1316 | Apache ODE | GHSA, NVD | a 2009 fix (ODE 1.3.3) with no linked commit; Buildr build |
| CVE-2018-12914 | PublicCMS | NVD | removes `..` from entry names (sanitizer) |
| CVE-2018-18315 | lemon | NVD | suffix validator |
| CVE-2018-18831 | MCMS | GHSA, NVD | no fix commit |
| CVE-2018-1999020 | ONOS | NVD | Buck/Bazel build; fix on Gerrit |
| CVE-2018-8041 | Apache Camel mail | GHSA (QLCoder dataset) | FileUtil.stripPath on attachment names; no file write |

## 4. Files
- `reserves.md`: this record. `reserves.json`: the four reserves with the queue's fields, draft `project_info` and
  `fix_info` rows, confidence, and every dropped candidate with its reason.
- `search-reserves/`: the NVD feed extract (`nvd_feed_path_traversal_extract.json.gz`), the records with fix links
  in both windows, GitHub's reviewed Maven advisories for both windows, the Java patch screen, D-075's named CVE ids,
  and the scripts. The patches and repository clones stayed in the session's scratch folder and are not kept.
