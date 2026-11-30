# Fresh cohort for D-085: screening and proposed queue

**Status.** A proposal for the coordinator, 24 Nov 2026, 17:15 SGT. The coordinator records the frozen queue in
`DECISIONS.md`. Nothing here is committed to the repository. Machine-readable copy: `queue.json` (same folder).

**Key finding.** None of the four benchmark CVEs meets D-075's rule, so the queue holds only the three advisory CVEs
the search found. Three is the minimum D-085's success criterion needs. Stage 6's label builder produced a usable
specification for 6 of 8 eligible projects, so one label failure would leave the study below three scorable CVEs.

**What was not done.** No QLCoder run, label chain, CodeQL job or other model CLI was run on any of these CVEs. No
held-out label specification, label file or labelled program was opened, from Stage 6 or elsewhere. The paper
holdout (CVE-2022-25842, CVE-2022-31195, CVE-2022-32287) was used by name only. Web requests carried the generic
client name `lwt-research-client` and no personal details.

**Inputs read.** `AGENTS.md`, D-075 and D-085 (stage6 at fdbc452); `reports/variant_triage/`;
`reports/replication/qlcoder_runs.jsonl`; `$LWT_DATA_ROOT/data/stage6-scale/<CVE>/` (synthesis, factoring and offer
records); `docs/STAGE6_SCALE_CHECK.md`; `configs/split.yaml`; `configs/extra_targets/`; upstream's
`data/project_info.csv` and `fix_info.csv`; the four subjects' public sources and CVE diffs under
`$LWT_DATA_ROOT/data/subjects/src/`; the frozen corpus's NVD records of the four.

## 1. Proposed queue

Ordering: benchmark CVEs first, in CVE-id order (none is eligible, see §2), then the advisory CVEs in CVE-id order.
CVE-id order here means year, then sequence number numerically. Plain string order would put CVE-2022-4583 last.

| # | CVE | Project, repository | Fix commit | Fix method | Check, and the write it protects | Build | Versions (vulnerable → fixed) | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2022-4583 | jLEMS, `LEMS/jLEMS` | [8c22463](https://github.com/LEMS/jLEMS/commit/8c224637d7d561076364a9e3c2c375daeaf463dc) | `JUtil.unpackJar(File fjar, File fout)`, `src/main/java/org/lemsml/jlems/io/util/JUtil.java` | `f.toPath().normalize().startsWith(fout.toPath().normalize())`, else throw; protects `new FileOutputStream(f)` (and `mkdirs` of directory entries) | Maven, 1 module, 563 main files; both dependencies on Maven Central | `v0.10.6` → `v0.10.8` | eligible |
| 2 | CVE-2022-21675 | Bytecode Viewer, `Konloch/bytecode-viewer` | [c968e94](https://github.com/Konloch/bytecode-viewer/commit/c968e94b2c93da434a4ecfac6d08eda162d615d0) + [1ec0265](https://github.com/Konloch/bytecode-viewer/commit/1ec02658fe6858162f5e6a24f97928de6696c5cb) | `ZipUtils.unzipFilesToPath(String jarPath, String destinationDir)`, `src/main/java/the/bytecode/club/bytecodeviewer/util/ZipUtils.java` | `f.getCanonicalPath().startsWith(canonicalDestDir)` (destination canonicalized, with a trailing separator, at method entry), else skip the entry; protects `new FileOutputStream(f)` | Maven, 1 module, 278 main files; some dependencies only on JitPack, Google Maven or in `libs/` | `v2.10.16` → `v2.11.0` | eligible with caveats |
| 3 | CVE-2022-39367 | QTIWorks, `davemckain/qtiworks` | [1a46d6d](https://github.com/davemckain/qtiworks/commit/1a46d6d842877ba2b824d5c269845827e2e0ccac) | `AssessmentPackageFileImporter.tryUnpackZipFile(File importSandboxDirectory, MultipartFile multipartFile)`, `qtiworks-engine/src/main/java/uk/ac/ed/ph/qtiworks/services/AssessmentPackageFileImporter.java` | `destFile.toPath().normalize().startsWith(importSandboxDirectory.toPath().normalize())`, else throw; protects `new FileOutputStream(destFile)` | Maven, 7 modules, 917 main files; three artifacts only in the University of Edinburgh's repository | `1.0-beta14` → `1.0-beta15` | eligible with caveats |

All three fixes add the check inside the one main-source method that also performs the JDK write, before it; no other
main-source method changes, except whitespace in Bytecode Viewer (below). None is in QLCoder's dataset, in D-075's
considered list, on Snyk's 2018 Zip Slip list, or in a group or repository of the library sources or the paper
holdout. None of the three appears anywhere in the repository's records or reports.

### 1.1 CVE-2022-4583, jLEMS (eligible)
- **Advisory.** NVD published 2022-12-17; assigned by VulDB (VDB-216169); CWE-22. No GitHub advisory alias.
- **Commits.** Fix `8c224637d7d561076364a9e3c2c375daeaf463dc` (pull request 103, merged as 3e78551); buggy commit
  (its first parent) `a1c2c5a37f7687da38ef71cc81c1ef9f0eebb67c`. The fix adds three lines inside `unpackJar` only.
- **Fix method in the fixed version.** Class `JUtil` lines 23–379; `unpackJar` lines 200–238. Check at 208–210:
  `if (!f.toPath().normalize().startsWith(fout.toPath().normalize())) throw new RuntimeException("Bad zip entry");`
  right after `File f = new File(fout, je.getName())`. Then `f.mkdirs()` for directory entries, or
  `f.getParentFile().mkdirs()` and `new FileOutputStream(f)` (line 223) for files.
- **Build.** Maven, one module, 618 Java files (563 main). Dependencies: `org.codehaus.janino:commons-compiler-jdk:3.1.0`
  and `junit:junit:4.13.1` (test), both on Maven Central (checked on Google's Central mirror); no extra repositories.
  The POM says Java 1.7; the code is plain Java 7, so the label chain's default release 8 should compile it.
- **Versions.** `v0.10.6` (5b391a3, 2021-12-16), the buggy commit's parent; the buggy commit itself only fixes typos in
  `Parameter.java`. `v0.10.8` (f6c98c2, 2023-09-20) is the first tag containing the fix; no tag lies between.
- **Groups.** The fix commit is one of Jonathan Leitschuh's automated Zip Slip fixes (commit message "vuln-fix: Zip Slip
  Vulnerability", bug tracker JLLeitschuh/security-research#16, co-authored by Moderne, found with CodeQL's
  `java/zipslip` and OpenRewrite). That is the origin the split gives Widoco CVE-2022-4772 (`zip-slip-leitschuh-2022`),
  a course holdout, not a library source or paper holdout. Suggested related group: `jlems`.
- **Caveats.** The fixed check is the same automated template as Widoco's, one of the six Stage 6 targets the D-085
  method was found on: the CVE, the project and its code are unseen, the form of the fixed check is not (§4).

### 1.2 CVE-2022-21675, Bytecode Viewer (eligible with caveats)
- **Advisory.** NVD published 2022-01-12; GitHub CNA, GHSA-3wq9-j4fc-4wmc; CWE-22.
- **Commits.** Two consecutive fix commits by the maintainers on 7 Jan 2022: `c968e94b2c93da434a4ecfac6d08eda162d615d0`
  adds `if (!f.getCanonicalPath().startsWith(destinationDir)) { ...; continue; }`, and
  `1ec02658fe6858162f5e6a24f97928de6696c5cb`, 15 minutes later, canonicalizes the destination with a trailing
  separator at method entry and uses that. Buggy commit `5624f3f0105ec8ba3092adb3eb0529e3b9a2e396` (first parent of
  c968e94). Upstream's format allows both: `fix_commit_ids = c968e94…;1ec0265…`.
- **Fix method in the fixed version (1ec0265).** Class `ZipUtils` lines 36–213; `unzipFilesToPath` lines 46–97. The
  write `new FileOutputStream(f)` (after `parent.mkdirs()`) is in the same loop, after the check.
- **Build.** Maven, one module, 282 Java files (278 main). The POM adds Google's Maven, JitPack and an in-repository
  `libs/` folder; at least the JitPack builds of FernFlower, dex2jar and Procyon and `eu.bibl.banalysis:byteanalysis`
  (`libs/`) are not on Maven Central. The target file imports only JDK classes.
- **Versions.** `v2.10.16` (e4543ea, 2021-08-12; `ZipUtils.java` identical to the buggy commit's) → `v2.11.0` (f85ee82,
  2022-01-11).
- **Groups.** Its own origin (the maintainers' advisory). Suggested groups: `bytecode-viewer-2022`, `bytecode-viewer`.
- **Caveats.**
  - The build does not resolve from Maven Central alone. The label chain fetches `compile_deps` from Central only, so
    the module will not compile whole, and its variants would depend on the inherited-error rule, as goomph's did.
  - The check has two parts: the canonical destination is computed at method entry. That is mpxj's shape (canonical
    `startsWith` with a separator, directory hoisted), on which the label builder failed twice (D-073).
  - The first fix commit also re-formats two other methods, `zipFile` and `zipFolder` (whitespace only).
  - On failure the method skips the entry instead of throwing.

### 1.3 CVE-2022-39367, QTIWorks (eligible with caveats)
- **Advisory.** NVD published 2022-10-28; GitHub CNA, GHSA-xrjg-59rc-4j42; CWE-22.
- **Commits.** Fix `1a46d6d842877ba2b824d5c269845827e2e0ccac` (pull request 81, merged as 88d9786); buggy commit
  `43e10fbb8c257b3f5b9c1cce6084a67b8e3761a5`. The fix adds three lines inside `tryUnpackZipFile` only. The
  maintainer's follow-up 0319115 replaces the throw with a log message and `return false`; the released 1.0-beta15
  has that version.
- **Fix method in the fixed version (1a46d6d).** Class `AssessmentPackageFileImporter` lines 82–300;
  `tryUnpackZipFile` lines 151–193. Check at 163–165, right after
  `File destFile = new File(importSandboxDirectory, zipEntry.getName())`. Then
  `ServiceUtilities.ensureFileCreated(destFile)` (a project helper that creates the file) and
  `new FileOutputStream(destFile)` (line 168).
- **Build.** Maven, 7 modules, 1,056 Java files (917 main; the target module `qtiworks-engine` has 196, JQTI+ 607).
  The parent POM adds `https://www2.ph.ed.ac.uk/maven2` (reachable on 24 Nov). `net.sf.saxon:saxon9:9.1.0.8`,
  `net.oauth.core:oauth-*:20100601` and `uk.ac.ed.ph.snuggletex:*:1.3-SNAPSHOT` are not on Maven Central (HTTP 404 on
  Google's Central mirror); the rest are. `qtiworks-engine` also needs its sibling modules' sources.
- **Versions.** `1.0-beta14` (a0fb3aa, 2021-12-14) → `1.0-beta15` (9384872, 2022-10-28). Both tags sit on the
  production branch and the fix on master; the target file is identical in 1.0-beta14 and the buggy commit.
- **Groups.** The same Leitschuh campaign as jLEMS (and Widoco). Suggested related group: `qtiworks`.
- **Caveats.**
  - The build does not resolve from Maven Central alone, and the target module needs its siblings: as for Bytecode
    Viewer, the variants would depend on the inherited-error rule.
  - The same automated fix template as Widoco's (as for jLEMS).
  - The fix commit throws, while the release returns false. The pipeline's fixed version is the fix commit.
  - The first effect on the target path is a project helper that creates the file; the JDK write follows on the next
    line.

### 1.4 What the pipeline needs later
Drafts of each CVE's `project_info.csv` and `fix_info.csv` rows, in the columns of `configs/extra_targets/`, are in
`queue.json` (`draft_rows`; spans computed from each fix commit's file; the `id` column is left to the coordinator).
All three have NVD CVE API 2.0 records, so `scripts/pin_extra_nvd.py` can pin them as it pinned D-075's targets. Each
also needs its split entry with group evidence and `scripts/prepare_subject.py --no-subjects-csv`, both after the
queue is frozen.

## 2. The four benchmark CVEs

D-075's rule (§ Eligibility, reviews EX-003 and EX-004): the fix adds a check on the resolved path before a JDK file
**write**, in one method. Reads and deletes are not eligible, because the frozen blind label question asks whether a
variant creates or overwrites a file outside its destination. A target is also ineligible when a comparison the frozen
rule needs cannot be made, as for Yamcs, whose check sat in a helper so that no one-edit twin could be generated.

| CVE | (a) Sonnet 5.5 replication run | (b) Scale-check factoring | (c) D-075's rule (public diff, fixed source) | (d) Groups | (e) Build, triage, label builder | Verdict |
|---|---|---|---|---|---|---|
| CVE-2018-17297, hutool | accepted, iteration 1 of 1 | accepted automatically | **fails**: the check is a new helper in another class (`FileUtil.checkSlip`, reached through `FileUtil.file`); the write is in `FileUtil.getOutputStream`, via `ZipUtil.copy` | own origin; no shared repository | Maven, builds; triage: tool changes (below) | **ineligible** |
| CVE-2020-17519, Flink | accepted, iteration 1 of 1 | accepted automatically | **fails**: a read, and the fix is a basename sanitizer, not a resolved-path check | own origin; no shared repository | Maven, 6,511 files; triage: build cost | **ineligible** |
| CVE-2022-36007, Venice | accepted, iteration 1 of 1 | accepted automatically | **fails**: a read, and the fix changes an existing check inside a boolean predicate | own origin; no shared repository | Gradle, vulnerable version's dependencies failed | **ineligible** |
| CVE-2023-41044, Graylog | accepted, iteration 1 of 1 | accepted automatically (its diff was spot-read, clean) | **fails**: a read and a delete, and the fix changes an existing check inside a void helper | own origin; no shared repository | Maven, 3,136 files; triage: rebuild cost | **ineligible** |

One-line reasons:
- **hutool.** Neither the check nor the write is in the fix method `ZipUtil.unzip`, which only swaps
  `new File(outFile, name)` for `FileUtil.file(outFile, name)`: the Yamcs case (EX-004).
- **Flink.** `getFile` only builds `new File(logDir, new File(param).getName())`; the file is read and served elsewhere.
- **Venice.** The check guards `Files.readAllBytes` in `loadFile`; the fix only turns a String `startsWith` into a
  Path `startsWith`.
- **Graylog.** The check guards `Files.copy(file, outputStream)` (a download) and `Files.delete`; the fix again only
  turns the existing check into a Path `startsWith`.

Details, by item:
- **(a) Replication.** `reports/replication/qlcoder_runs.jsonl`, model `claude-sonnet-5-5`, all accepted at their first
  iteration: `q-CVE-2018-17297-claude-sonnet-5-5-20261113-002349`, `q-CVE-2020-17519-claude-sonnet-5-5-20261113-010336`,
  `q-CVE-2022-36007-claude-sonnet-5-5-20261113-020253`, `q-CVE-2023-41044-claude-sonnet-5-5-20261113-021456`. The scale
  check's `synthesis.json` freezes each of these queries.
- **(b) Factorings.** All four are `accepted` in `$LWT_DATA_ROOT/data/stage6-scale/<CVE>/factoring.json` (with
  `factoring.diff` and `factoring.run` beside it). The hosts are
  `$LWT_DATA_ROOT/runs/f-<CVE>-claude-sonnet-5-5-<time>/out/factored/query.ql`, with times 20261123-201856 (hutool),
  -205133 (Flink), -214607 (Venice) and -221656 (Graylog). Both fits made offers on all four. The scale check accepted
  factorings without Stage 6's diff review; of these four, only Graylog's diff was among the five spot-read on 23 Nov.
- **(c) The fixes.** hutool's diff adds `checkSlip` (canonical `startsWith` without a separator) to `FileUtil` and
  routes four `FileUtil.file` overloads through it. Flink's replaces the path parameter by its basename. Venice's
  changes `fl.getCanonicalPath().startsWith(dir_.getCanonicalPath())` into the `toPath()` form in
  `isFileWithinDirectory`. Graylog's changes the canonical String check in `ensureFileWithinBundleDir` into
  `toAbsolutePath().normalize()` plus Path `startsWith`. D-075 also rejected fixes that change an existing check
  rather than add one (ARRP, Opencast, APOC and others), which Venice's and Graylog's are.
- **(d) Groups.** None shares a group or repository with the library sources (codehaus-plexus, zt-zip, zip4j, the 2018
  Zip Slip disclosure) or the paper holdout (one-java-agent, DSpace, UIMA). hutool's NVD record (2018-09-21) cites only
  hutool issue 162, and hutool is not on Snyk's 2018 list; its fix's code comment links an NSFOCUS write-up of Zip
  Slip, a weak tie to the 2018 disclosure that D-058's evidence standard does not count. Flink cites Apache's
  announcement (NVD lists CWE-552); Venice GHSA-4mmh-5vw7-rgvj; Graylog GHSA-2q4p-f6gf-mqr5.
- **(e) Build and the label builder.**
  - *hutool*: Maven; `hutool-core` (303 files) declares no dependencies, so it would compile. The triage asks for
    tool changes: overload-aware renaming (8 `unzip` overloads), replacement text for the fixed base, a reference fix
    spanning two files, and a degenerate T02. The frozen fixed-base twins are generated from the fixed version's own
    check inside the target method, which hutool's lacks, so the label builder would most likely fail as it did on
    Yamcs ("twins").
  - *Flink*: Maven, 6,511 main files in 134 modules; `flink-runtime` also has Scala sources, and the 1.11.2 tag and
    the fix commit differ in 1,746 main files. The triage drops T09 (the read is in the caller).
  - *Venice*: Gradle; the vulnerable version's dependencies did not resolve (`reports/subjects.csv`). The triage needs
    the sibling witness, replace semantics and method-level matching (relative names bypass the check in both trees).
  - *Graylog*: Maven, 2,928 main files in `graylog2-server` and 148 declared dependencies. The triage needs the sibling
    witness, replace semantics and T09 as moves at the two call sites.
  - For Flink, Venice and Graylog the deciding problem is not the build: the frozen blind question asks about writes,
    and EX-003 requires a separate question, audit evidence and scoring rule, preregistered before their labels.

## 3. The advisory search

**Window and time.** Java CWE-22 advisories published 2019 to 2022 (by the NVD record's publication date). The search
ran from 16:41 to 17:15 SGT on 24 Nov, about 35 minutes of the three hours allowed; it stopped when every source
below had been read, not at the limit.

**Rule applied to each candidate.** A public fix commit that adds a check on the resolved path (canonical or
normalized path plus a containment test) before a JDK file write (`FileOutputStream`, `Files.write`, `copy`,
`newOutputStream`, archive-extraction writes), inside one method; tagged vulnerable and fixed versions; a build that
resolves from Maven Central. Excluded: QLCoder's 40 replication CVEs; the groups and repositories of the library
sources and the paper holdout; every candidate D-075 considered; string blacklists, decoders and validators without a
resolved-path check; fixes spread over several methods. Following D-075, projects already among Stage 6's targets
(main study or extra targets) were excluded too, and the 2018 Zip Slip group was checked against Snyk's list.

### 3.1 Sources and queries
1. **GitHub's reviewed advisories**, through OSV's Maven export (`https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip`,
   fetched 16:41): 7,268 Maven advisories; 189 carry a path-traversal CWE (CWE-22 to CWE-40) and a CVE id or GitHub
   publication in 2019 to 2022; 121 of them have 2019–2022 CVE ids. A second pass over all Maven advisories with
   2019–2022 CVE ids searched summaries for "zip slip", "path/directory traversal", "arbitrary file write" and
   "extract": it found three more (pgjdbc, MCMS, Opencast), all dropped (§3.3).
2. **NVD CVE API 2.0** (`services.nvd.nist.gov/rest/json/cves/2.0`, no key), publication dates 2019-01-01 to
   2022-12-31 in 110-day slices: `cweId=CWE-22` (1,898 records) and `keywordSearch` = `traversal` (1,571), `slip` (32),
   `zip` (221), `archive` (305), `extract` (431), `unzip` (29); 2,784 distinct records. The keyword queries were needed
   because `cweId` misses records whose CWE-22 comes only from the CNA (Widoco's VulDB record, for one).
3. **Every linked fix.** All GitHub commit and pull-request links in those NVD records and in the in-window advisories
   were fetched as patches (360 downloads, 354 valid): 96 touch Java files, in 61 repositories. A script flagged added
   `startsWith` lines next to canonical or normalized paths and listed write calls; every Java patch's flags were
   checked and the plausible ones read in full.
4. **Java records without a fix link.** NVD records naming `.java` files or Java (45), records linking a GitHub
   repository (607 repositories; the 103 whose records describe a write, upload or archive were screened by
   description and the Java ones examined) and records
   linking only a GitHub advisory (47) were read individually. Where a fix was not linked, it was looked up in the
   repository's history (DKPro Core, fabric8, Apache Ivy, IcedTea-Web, spring-integration-zip, OneDev's commons,
   diyhi bbs) or advisory page (OneDev, MeterSphere, WeCube).
5. **Group and overlap checks.** Snyk's Zip Slip list (`github.com/snyk/zip-slip-vulnerability`, README fetched 24 Nov),
   `configs/split.yaml`, upstream's `data/project_info.csv` (QLCoder's 60 CWE-22 CVEs), D-075's lists, and a grep of
   the stage6 checkout, `lwt-s6-extra` and `lwt-s6-extra-dev` for the finalists' names (none found).
6. **One web search** ("zip slip" Java fix commit advisory, Maven). It surfaced three more automated-fix projects
   (JBoss Forge Furnace, Raccoon, Pallas) and frontend-maven-plugin; NVD keyword searches found no CVE for any of them.
7. **Verification of the finalists** (and of some drops): blobless clones without checkout in the session's scratch
   folder, for tags, first parents, fix scope, spans and POMs; Google's Maven Central mirror for dependency
   availability (Central itself rate-limited this machine on 23 Nov).

### 3.2 Funnel
- **Reviewed advisories with 2019–2022 CVE ids: 121.**
  - 42 Jenkins core or plugins: their builds resolve from `repo.jenkins-ci.org`, not Maven Central (several are also
    reads, blacklists or D-075 rejections). CVE-2019-10352, -10375, -10436, -16540, CVE-2020-2139, -2254, -2275, -2277,
    -2278, -2293, CVE-2021-21605, -21683, -21686, -21690, -21692, -21698, CVE-2022-23107, -23113, -25178, -25188,
    -27203, -27208, -28146, -28148, -28156, -28157, -30947, -30948, -30949, -34170, -34171, -34172, -34173, -34177,
    -34179, -36889, -36890, -36894, -41231, -41235, -45381, -45388.
  - 30 in QLCoder's dataset: 18 replication CVEs, 4 course holdouts (mpxj, Karaf, goomph, TestNG), the 3 paper-holdout
    CVEs (by name), and 5 other benchmark entries (CVE-2019-0194, CVE-2022-24897, CVE-2022-2712, CVE-2022-31159,
    CVE-2022-37422; reasons in §3.3).
  - 49 others, each read (§3.3).
- **Reviewed advisories with older CVE ids (most published by GitHub in 2022): 68**, out of the window.
- **Reviewed advisories without a path-traversal CWE, found by the summary search: 3** (§3.3).
- **NVD-only Java candidates read: 40 CVEs**: the three finalists (Bytecode Viewer, QTIWorks, jLEMS) and 37
  dropped (§3.3).
- **In all, 97 CVEs were read individually; 3 fit the rule.**

### 3.3 Dropped candidates read individually

| CVE | Project | Seen in | Why dropped |
|---|---|---|---|
| CVE-2019-0191 | Apache Karaf | GHSA | Karaf is the repository of the course holdout CVE-2022-22932 (a Stage 6 main-study target) |
| CVE-2019-0226 | Apache Karaf config | GHSA | `contains("..")` blacklist in two methods; Karaf repository (as above) |
| CVE-2019-11082 | DKPro Core | GHSA, NVD | checks added in several methods (DatasetLoader and Explode's per-format extractors); write via commons-io |
| CVE-2019-13237 | OpenCms | GHSA | local file inclusion (read); no fix commit, only a branch link |
| CVE-2019-15630 | Mule runtime | GHSA | no public fix commit |
| CVE-2019-18393 | Openfire | GHSA, NVD | read (PluginServlet) |
| CVE-2019-25075 | Gravitee APIM | GHSA | read; no fix commit |
| CVE-2019-3799 | Spring Cloud Config | GHSA | read |
| CVE-2020-14366 | Keycloak | GHSA | read (themes) |
| CVE-2020-17518 | Apache Flink | GHSA | a write, but the fix is a basename sanitizer (`new File(name).getName()`), not a resolved-path check |
| CVE-2020-21125 | UReport2 | GHSA | remote code execution; no fix commit |
| CVE-2020-36321 | Vaadin flow-server | GHSA, NVD | read (development-mode handler) |
| CVE-2020-5280 | http4s | GHSA | Scala; read |
| CVE-2020-5421 | Spring Framework | GHSA | RFD filter, not containment |
| CVE-2020-6950 | Eclipse Mojarra | GHSA, NVD | read |
| CVE-2020-7647 | Jooby | GHSA, NVD | read (static assets) |
| CVE-2021-20218 | fabric8 kubernetes-client | GHSA, NVD | tar write, but the fix normalizes the entry name and rejects null (copied FilenameUtils.normalize), no resolved-path check: the Kubernetes EX-009 shape |
| CVE-2021-21234 | spring-boot-actuator-logview | GHSA | read |
| CVE-2021-22114 | spring-integration-zip | GHSA, NVD | changes an existing check; the project is on Snyk's 2018 Zip Slip list (CVE-2018-1261/1263), the library sources' origin group; Gradle |
| CVE-2021-32643 | http4s | GHSA | Scala |
| CVE-2021-32769 | Micronaut | GHSA, NVD | read |
| CVE-2021-33036 | Hadoop YARN | GHSA | privilege escalation, not containment |
| CVE-2021-3856 | Keycloak | GHSA, NVD | read |
| CVE-2021-40525 | Apache James | GHSA | no fix commit linked; the Sieve storage fix in this repository (SieveFileRepository.enforceRoot, listed for replication CVE-2022-22931) is a helper used by many methods |
| CVE-2021-42767 | Neo4j APOC | GHSA, NVD | Gradle build; not inspected further |
| CVE-2021-43795 | Armeria | GHSA | read (FileService) |
| CVE-2021-44138 | Caucho Resin | GHSA | closed source |
| CVE-2021-44548 | Apache Solr | GHSA | Windows UNC paths, not containment |
| CVE-2021-46037 | MCMS | GHSA | no fix commit linked |
| CVE-2021-46062 | MCMS | GHSA | delete; no fix commit |
| CVE-2022-0673 | Eclipse LemMinX | GHSA | URI normalization plus a `contains("/../")` blacklist across several methods and files |
| CVE-2022-23532 | Neo4j APOC | GHSA | considered and rejected in D-075 |
| CVE-2022-23620 | XWiki skinx | GHSA | read |
| CVE-2022-26612 | Apache Hadoop | GHSA | symlinks and Windows; no single fix commit |
| CVE-2022-28981 | Liferay | GHSA | read; very large |
| CVE-2022-29253 | XWiki oldcore | GHSA, NVD | read |
| CVE-2022-31268 | Gitblit | GHSA | read |
| CVE-2022-34271 | Apache Atlas | GHSA | considered and rejected in D-075 |
| CVE-2022-37423 | Neo4j APOC | GHSA | partial-path fix changes an existing check |
| CVE-2022-37865 | Apache Ivy | GHSA, NVD | the check is a call to a new boolean helper in another class (FileUtil.isLeadingPath) and the write goes through FileUtil.copy; Ant build |
| CVE-2022-37866 | Apache Ivy | GHSA | pattern-token validation across 7 files |
| CVE-2022-38723 | Gravitee APIM | GHSA | read; no fix commit |
| CVE-2022-42123 | Liferay | GHSA, NVD | no fix commit linked (Elasticsearch connector); very large |
| CVE-2022-42125 | Liferay | GHSA, NVD | no fix commit linked (FileUtil.unzip); very large |
| CVE-2022-4493 | SCIFIO | GHSA, NVD | considered and rejected in D-075 (fix in test sources) |
| CVE-2022-45802 | Apache StreamPark | GHSA | considered and rejected in D-075 (Scala) |
| CVE-2022-45921 | FusionAuth | GHSA | closed source |
| CVE-2022-46178 | MeterSphere | GHSA | file-name validator (commit 3a890ee); very large |
| CVE-2022-4772 | Widoco | GHSA, NVD | a D-075 extra target |
| CVE-2022-26520 | pgjdbc | GHSA (no CWE-22) | file write through the loggerFile connection property; the fix (42.3.3) removes that file logging instead of checking a path |
| CVE-2022-47042 | MCMS | GHSA (CWE-434) | arbitrary file write; no fix commit linked |
| CVE-2021-43821 | Opencast | GHSA (CWE-552) | read (ingest of local files) |
| CVE-2019-0194 | Apache Camel | GHSA (QLCoder dataset) | fix spread over three methods (GenericFileEndpoint, GenericFileProducer) |
| CVE-2022-24897 | XWiki commons | GHSA, NVD (QLCoder dataset) | Velocity sandbox, not a resolved-path check |
| CVE-2022-2712 | GlassFish | GHSA (QLCoder dataset) | URL filter (read) |
| CVE-2022-31159 | AWS SDK for Java | GHSA, NVD (QLCoder dataset) | partial-path fix changes an existing check; fix commit is a release-sized commit |
| CVE-2022-37422 | Payara | GHSA (QLCoder dataset) | URL filter (read) |
| CVE-2018-19586 | Silverpeas | NVD (published 2019) | upload write, but no fix commit linked; the record blames a StringUtil name check |
| CVE-2019-10185 | IcedTea-Web | NVD | nested-jar name `contains("..")` then hashed (blacklist) |
| CVE-2019-13623 | Ghidra | NVD | Gradle; issue link only |
| CVE-2019-18212 | lsp4xml (now LemMinX) | NVD | check via a helper in getResource; the write is in downloadResource |
| CVE-2019-3580 | OpenRefine | NVD | OpenRefine is a D-075 extra-target project (CVE-2023-37476, CVE-2024-49760) |
| CVE-2019-9611 | OFCMS | NVD | no fix commit linked (Gitee) |
| CVE-2020-12443 | BigBlueButton | NVD | read |
| CVE-2020-15097 | loklak | NVD | check in a new helper (IO.resolvePath), not before a write in one method |
| CVE-2020-15124 | Goobi viewer | NVD | read |
| CVE-2020-21522 | Halo | NVD | Gradle; issue link only |
| CVE-2020-24621 | OpenMRS htmlformentry | NVD | restricts which files load (read), several files |
| CVE-2020-36628 | Calsign APDE | NVD (VulDB) | Android app (Gradle and the Android SDK) |
| CVE-2020-4039 | SUSI.AI server | NVD | read; Gradle |
| CVE-2021-21251 | OneDev | NVD | the advisory names no fix commit; the flaw is in TarUtils of OneDev's separate commons library |
| CVE-2021-30048 | novel-plus | NVD | read |
| CVE-2021-39180, CVE-2021-41152, CVE-2021-41242 | OpenOLAT | NVD | several commits and up to 14 files; very large |
| CVE-2021-43099 | diyhi bbs | NVD | no fix commit linked (commits are all titled 'update') |
| CVE-2021-43289, CVE-2021-43290 | GoCD | NVD | Gradle; large |
| CVE-2021-45746 | WeCube | NVD | upload file-name validator (commit 1164dae) |
| CVE-2022-1721 | draw.io | NVD | read |
| CVE-2022-24830 | OpenClinica | NVD | reads in several servlets |
| CVE-2022-28052 | Roothub | NVD | no fix commit |
| CVE-2022-28945 | WeCube | NVD | no fix (issue still open) |
| CVE-2022-31255, CVE-2022-43753 | Uyuni | NVD | SUSE spacewalk, very large, not a Maven Central build; not inspected further |
| CVE-2022-36593 | kkFileView | NVD | delete |
| CVE-2022-38301 | OneDev | NVD | `directory.contains("..")` blacklist |
| CVE-2022-39221 | McWebserver | NVD | read (HTTP server) |
| CVE-2022-39259 | jadx | NVD | denial of service |
| CVE-2022-4402 | DocSys | NVD (VulDB) | Gitee issue only, no fix commit |
| CVE-2022-4494 | MCPMappingViewer | NVD (VulDB) | rule-shaped fix (same campaign as jLEMS), but no tag contains it, and Gradle |
| CVE-2022-4594 | TJWS2 | NVD (VulDB) | `contains("../")` blacklist |
| CVE-2022-4773 | cloudsync | NVD (VulDB) | partial-path change of an existing check (symlink target); unsupported when assigned |
| CVE-2022-45290 | KbaseDoc | NVD | delete |

### 3.4 Not read individually
- The 68 reviewed advisories whose CVE ids predate 2019 (out of the window).
- The 42 Jenkins advisories above (build), and the 25 replication, holdout and paper-holdout CVEs in QLCoder's dataset.
- NVD records outside Java (PHP, JavaScript, Go, Python, C and C++, .NET, firmware), excluded by their descriptions,
  their linked patches or their repositories.

## 4. Points for the coordinator

1. **The benchmark half of the cohort is empty.** D-085 took the four CVEs from the 12 Nov triage, which predates
   EX-003 and EX-004 and counted reads, deletes and helper-only checks as "fits with caveats". Admitting any of them
   would need a new decision: a preregistered read and delete label question for Flink, Venice and Graylog (EX-003),
   and generator changes for hutool. Even with a read question, Venice's and Graylog's fixes change an existing check
   inside a helper, the Yamcs shape. Recording all four as "ineligible" dispositions seems the consistent reading.
2. **The queue has no margin.** Three candidates meet the rule, the minimum the success criterion needs, and item 2
   needs a repaired common pair on at least two of them. Widening the window or the rule is a new decision; D-075's
   2023–2025 search already took what fitted there.
3. **Two of the three builds do not resolve from Maven Central alone.** Bytecode Viewer needs JitPack, Google's Maven
   and its own `libs/`; QTIWorks needs the University of Edinburgh's repository and its sibling modules. The label
   chain fetches `compile_deps` from Central only, so both would lean on the inherited-error rule, as goomph did. Only
   jLEMS meets the build criterion as stated; the other two are listed with that departure for the coordinator to
   accept or drop.
4. **jLEMS and QTIWorks share Widoco's fix template.** Both fixes come from Jonathan Leitschuh's 2022 automated Zip
   Slip campaign, like Widoco CVE-2022-4772, one of the six Stage 6 targets on which the D-085 method was found. The
   CVEs, projects and code are new to the designers; the form of the fixed check is not. The campaign's fixes were
   found with CodeQL's `java/zipslip`, so standard CodeQL is likely to flag the vulnerable versions, as it completed
   3 of 4 pairs on Widoco (D-082). The split would give both Widoco's origin group; that group holds no library
   source, so the stated exclusions allow it.
5. **Bytecode Viewer's check has mpxj's shape** (canonical directory with a separator, hoisted to method entry), on
   which the label builder failed twice.
6. **Version details to carry into the split and the prepared manifests.** QTIWorks's release (1.0-beta15) returns
   false where the fix commit throws; jLEMS's fixed tag came 14 months after its fix; Bytecode Viewer's fix is two
   commits.
7. **The scale check already ran Stage 6's arms on the four benchmark CVEs' historical pairs** (23 Nov, both fits'
   offers). This does not matter for the queue, since none is eligible.

## 5. Files
- `queue.md`: this record. `queue.json`: the queue with draft `project_info` and `fix_info` rows, the benchmark
  screening (a) to (e), and every dropped candidate with its reason.
- `search/`: the inputs as fetched: the reviewed-advisory extract (`ghsa_maven_path_traversal.json`, 189 entries), the
  seven NVD query results (`nvd_*.json.gz`), the GitHub links and repositories taken from them, the Java patch screen
  (`patch_screen.json`, 96 patches), Snyk's list, and the scripts that produced them. The patches and repository
  clones stayed in the session's scratch folder and are not kept.
