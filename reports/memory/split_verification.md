# Split verification (wave 0; STAGE5_DESIGN §13; D-058)

Checked on 2026-11-13 for `configs/split.yaml`: each subject's origin group
(its disclosure) and related group (its repository, forks and related
projects). Construction and holdout subjects must not share either group
(handoff §15).

**Result.** Every group holds except two. Two CVEs reserved for the paper
holdout belong to the 2018 Zip Slip disclosure, the origin of three
construction subjects:
- CVE-2018-12036 (OWASP Dependency-Check): its NVD record cites the
  disclosure;
- CVE-2018-11762 (Apache Tika): Snyk's list of affected projects has a Tika
  row linking the same developers' thread that its NVD record cites.

Both left the paper holdout (D-058), which now has 3 subjects.

## 1. Origins: the NVD records in the frozen corpus

Source: the `nist_cve_cache` collection of
`$LWT_DATA_ROOT/data/corpus/corpus-20261111/chroma`, which holds each record's
`published_date` and `references_json`. "Zip Slip disclosure" means a
reference to `github.com/snyk/zip-slip-vulnerability` or
`snyk.io/research/zip-slip-vulnerability`. A `snyk.io/vuln/...` entry is
Snyk's vulnerability database, not the disclosure.

| CVE | Role | Published | Zip Slip disclosure cited | Other references |
|---|---|---|---|---|
| CVE-2018-1002200 | development | 2018-07-25 | yes | Red Hat errata, fix commit and PR, Debian DSA-4227, Snyk database |
| CVE-2018-1002202 | development | 2018-07-25 | yes | Snyk database, HPE bulletin |
| CVE-2018-1002201 | library_source | 2018-07-25 | yes | changelog, fix commit, Snyk database |
| CVE-2022-4244 | library_source | 2023-09-25 | no | Red Hat errata, advisory, bug 2149841 |
| CVE-2023-37460 | library_source | 2023-07-25 | no | GHSA-wh3p-fphp-9h2m, fix commit, 4.8.0 release |
| CVE-2022-26049 | course_holdout | 2022-09-11 | no | fix commit, PR, Snyk database |
| CVE-2025-0851 | course_holdout | 2025-01-29 | no | AWS-2025-003, GHSA, 0.31.1 release |
| CVE-2020-35460 | course_holdout | 2020-12-14 | no | changes report, fix commit, Oracle CPU January 2021 |
| CVE-2022-22932 | course_holdout | 2022-01-26 | no | Apache Karaf advisory |
| CVE-2022-4065 | course_holdout | 2022-11-19 | no | fix commit, PR, 7.7.1 release, VulDB |
| **CVE-2018-12036** | **paper_holdout (removed)** | 2018-06-07 | **yes** | release notes |
| **CVE-2018-11762** | **paper_holdout (removed)** | 2018-09-19 | no, but on Snyk's list (§1b) | SecurityFocus BID 105515, Tika developers' list |
| CVE-2022-25842 | paper_holdout | 2022-05-01 | no | project code, PR and commit, Snyk database |
| CVE-2022-31195 | paper_holdout | 2022-08-01 | no | fix commits, GHSA-8rmh-55h4-93h5 |
| CVE-2022-32287 | paper_holdout | 2022-11-03 | no | oss-security, Apache announcement |

## 1b. Origins: Snyk's list of affected projects

Source: `README.md` of `github.com/snyk/zip-slip-vulnerability`, fetched at
2026-11-12T18:52Z (UTC), searched for each subject's project and
organization names.
- **Listed:** plexus-archiver, zt-zip and zip4j (the construction subjects of
  `zip-slip-2018`), OWASP DependencyCheck (CVE-2018-12036, fix 3.2.0), and
  Apache Tika. Tika's row gives 19/9/2018, version 1.19, no CVE, and links
  the Tika developers' thread
  (`lists.apache.org/thread.html/ab2e1af389…`). That is the thread
  CVE-2018-11762's NVD record cites, so Snyk counts that fix in the
  disclosure.
- **Not listed:** plexus-utils, goomph, DJL, MPXJ, Karaf, testng,
  one-java-agent, DSpace, UIMA.

## 2. Related groups

- **plexus.** plexus-archiver's `pom.xml` declares `plexus-utils` in all four
  prepared versions: 3.0.24 and 3.1.0 for CVE-2018-1002200, and 3.5.1 and
  4.0.0 for CVE-2023-37460. Both repositories belong to codehaus-plexus.
  CVE-2018-1002200 and CVE-2023-37460 are in the same repository.
- **Forks.** GitHub's public repository records, fetched without credentials
  at 2026-11-12T18:47Z (UTC), show `fork: false` and no parent for all 14
  repositories:
  - construction: plexus-archiver, zip4j, zt-zip, plexus-utils;
  - course holdouts: goomph, djl, mpxj, karaf, and testng (`cbeust/testng`,
    which redirects to `testng-team/testng`);
  - paper holdouts: one-java-agent, DSpace, uima-uimaj, and the two removed
    (DependencyCheck, tika).
- **Shared code.** Every non-trivial `.java` file (at least 200 bytes,
  ignoring leading and trailing whitespace) of both versions of the 10
  prepared subjects was
  hashed: 6,781 distinct files. No file is identical across two related
  groups. The paper holdouts are not prepared (D-029), so they were not
  compared.

## Limits

- The NVD references are what the frozen corpus holds. Absence of a Zip Slip
  reference is not proof of an independent origin. Tika shows this: its NVD
  record does not cite the disclosure, but Snyk's list counts it. Snyk's list
  is the second check, and it names no other subject.
- Whole-file identity misses partly copied code. A copied extraction helper
  that was later edited would not show.

## Commands

```sh
# 1. NVD records (venv Python, corpus HOME so Chroma reads its own cache)
C=$LWT_DATA_ROOT/data/corpus/corpus-20261111
HOME=$C/home python -I - "$C/chroma" <<'EOF'
import sys, json, chromadb
col = chromadb.PersistentClient(path=sys.argv[1]).get_collection("nist_cve_cache")
got = col.get(ids=[...the 15 CVEs...], include=["metadatas"])
for cve, m in zip(got["ids"], got["metadatas"]):
    print(cve, m["published_date"], [r["url"] for r in json.loads(m["references_json"])])
EOF
# 1b. Snyk's list
curl -sSL https://raw.githubusercontent.com/snyk/zip-slip-vulnerability/master/README.md | grep -i -e tika -e <project>
# 2. Forks
curl -sSL -H "Accept: application/vnd.github+json" https://api.github.com/repos/<owner>/<repo>   # .fork, .parent
# 3. Dependency
grep -A1 "<artifactId>plexus-utils</artifactId>" $LWT_DATA_ROOT/data/subjects/src/<CVE>/<version>/pom.xml
# 4. Shared code: sha256 of each .java file of 200 bytes or more (stripped), grouped by related group
```
