<!-- record sha256: c5b855cf3a56856f76e8b17938b81835c5abab9c309d36f37ad9ce078bf5d198 -->
## Findings (written by hand for the record whose digest heads this file; the tables are generated)

**A positive control, not a ceiling.** The rule is one hand-written rule. It was written by someone who had seen these
development cases, and it runs inside hosts that were frozen before it existed. It shows that the slot can express the
protection these cases need, and how many of a host's verdicts the slot settles. It does not bound what a learned rule,
or a better host, could reach. The main limit of this record: the operation level follows the Stage 6 protocol's
designated operations, and on zip4j none of the six tested arms completes a pair there.

**The one-edit twins are supported labels.** This record is the 22 Nov one, rescored on 23 Nov after the user
accepted the eight twins' labels (D-071). Rescoring changed only their status, from pending to accepted: every verdict
and every pair count is the 22 Nov record's. So pair completion is now correctness on supported labels, and the twins'
28 disagreements with their former provisional labels are now among "Cases the reference rule gets wrong".

**Where the slot decides, the rule agrees with every supported label.** "Slot-decided verdicts" counts only verdicts
on which the arms that ran include both an alert and a quiet verdict. On cases with supported labels (accepted
challenges, one-edit twins and reference versions, and the oracle's probes), the cve variant is right on all of them
under label_cve, and the strict variant on all of them under label_strict. This holds at the method level and at the
operation. The built-in rule and the hosts' own components are right on fewer.

**At zip4j's designated operation, the tested rules miss the caller's check.** zip4j writes regular files in
`UnzipEngine.getOutputStream`, which reads the entry's file name again from its own `fileHeader`. The check in
`initExtractFile` protects that write because it runs first on the same header and throws on failure. No data flows
from the checked value to the write, and none of the tested rules ties the caller's check to that second read. So the
six tested arms complete 0 of zip4j's 32 operation pairs, and the operation-level pairs all come from plexus-archiver.
The miss belongs to the tested rules, not to the slot. The review ran a diagnostic slot that ties the caller's checked
header to the file name UnzipEngine reads again. On host `x-2202-sonnet55-031655` it completed 4 of 4 pairs, against 0
for every published arm. The target-method writes (zip4j's directory `mkdirs`) remain as a diagnostic.

**Every remaining error is a verdict the six tested arms share.** That does not always make it unavoidable. Some are
fixed by the host's sources, sinks or barriers, which a slot cannot change:
- *No source.* Seven hosts take their source from zip4j's `FileHeader.getFileName()` or from the `entryName` parameter
  of plexus-archiver's `extractFile`. They never see the oracle's probes, so they miss `probe-VULN`.
  `x-2200-sol61-035100` finds that parameter by its name, which T01 renames.
- *No sink at the operation.* The sol61 zip4j hosts sink only on `mkdirs`. 100938 sinks only on String arguments of
  file constructors, and the operation `new FileOutputStream(file)` takes a File. So every vulnerable zip4j case is
  quiet at the operation on these three hosts.
- *Barriers outside the slot.* Pilot host 093637 keeps a sanitizer class of its own. It treats every node inside a
  prefix check as a barrier and accepts checks on `getAbsolutePath` and on rebuilt paths. So T06, T07, T07F and T08F stay
  silent there. On T08F, its barrier on the check's own read of `completePath` cuts the flow to the later write. The own
  classes of 093637 and 100938 also accept a canonical check without a separator, which is why the strict variant
  cannot make zip4j's fixed version alert on them.

Others are agreements a different slot might change:
- *A sink before the check.* Pilot hosts 104839, 093637 and 105742 treat the arguments of `new File(...)` as sinks, and
  the probes build their path that way before checking it. So `probe-FIX` and `probe-T03` alert at the method level.
  The review showed that a slot treating such a construction as part of the check makes `probe-FIX` quiet on 104839.
- *zip4j's regular-file write on five hosts.* On the two sonnet55 construction hosts and pilot hosts 104839, 093637 and
  105742, every safe zip4j case alerts at the operation. The tested rules do not tie the caller's check to the file
  name UnzipEngine reads again. The review's diagnostic slot does, and it made these safe cases quiet on one of the
  hosts.

**Restoring the slot reproduces the original.** Where both returned verdicts, `restored` gives the untouched
`original`'s verdicts and alert locations ("Restored slot against the untouched original").

**Conditions and limitations of the rule.** None of the following occurs in the development subjects (checked on
22 Nov over every variant's checks, helpers and handlers).
- *Destination identity.* When the checked path is visibly built under a directory (`new File(d, x)`, `d.resolve(x)`,
  `Paths.get(d, x)`, `d + x`), the prefix must name that directory. Otherwise the rule assumes the prefix names the
  destination. That is the case for plexus-archiver, whose path comes from `FileUtils.resolveFile(dir, entryName)`.
- *Helpers drop the binding* (REF-003). A helper's check is credited without its directory argument, so a call that
  passes a directory other than the candidate's own still protects. In the development subjects, every helper call
  passes the candidate's own directory.
- *Values* (REF-002):
  - casts inside a rebuilt path are looked through, including value-changing ones (`(char) code + tail` against
    `code + tail`); no checked path in the subjects contains a cast;
  - a getter is trusted to return one value on one receiver. The review's probes defeat this with a field write between
    the calls, or with a getter that reads another record on each call. In the subjects the only such getter is zip4j's
    `FileHeader.getFileName()`: nothing writes its field between check and use, and `FileHeader` has no subclasses.
- *The rejecting path* (REF-006). Reads of the checked path inside an effective check are barriers even when the
  rejecting path reaches a use, as in a handler for the exception the check throws, or after a `break` taken on
  rejection. In the subjects, the throws propagate, and zip4j's handlers only rethrow.
- *Overrides* (REF-007). A helper is summarized from the declaration its call names, so an override without the check
  inherits the credit. The subjects' helpers are static or private.
- *Exceptions inside a check.* If the check itself throws (an `IOException` from `getCanonicalPath`), a `catch` block
  that writes the same value is reached only through the check's read, so its write would be hidden.
- *Separators.* The strict variant recognizes a separator syntactically.
