# Why jLEMS's method-level verdicts are saturated (coordinator's extract, 26 Nov 03:35)

Sources: $F/CVE-2022-4583/original/query.ql (QLCoder's accepted jLEMS query; the factored host keeps its Source and Sink and replaces only the barrier slot), the scoped slot's CodeQL result on the fixed T00 program ZS-615f49f86d (draw 1, cache result f3fcf971...), $F/export/predictions.jsonl, and the public fixed source (data/subjects/src/CVE-2022-4583/fixed).

1. The query's sink (query.ql, lines 39-48):
```
class Sink extends DataFlow::Node {
  Sink() {
    sinkNode(this, "path-injection")
    or
    exists(ClassInstanceExpr cie |
      cie.getConstructedType().hasQualifiedName("java.io", "File") and
      this.asExpr() = cie.getAnArgument()
    )
  }
}
```
The barrier (the slot) covers only accesses after a startsWith(normalize) guard.

2. The public fixed unpackJar (JUtil.java, lines 203-208):
```
      Enumeration<JarEntry> en = jf.entries();

      while (en.hasMoreElements()) {
         JarEntry je = en.nextElement();
         java.io.File f = new File(fout,  je.getName());
							if (!f.toPath().normalize().startsWith(fout.toPath().normalize())) {
```
The file object is built from the entry name before the fix's check.

3. On the fixed T00 program ZS-615f49f86d (safe under label_cve), draw 1, the CodeQL results of the scoped slot (v2's
selection; cache result 7c5f162f...), QLCoder's query (f3fcf971...), the built-in rule (0b9026d5...) and the hand-written
rule (662d5587...) each hold the same alerts in JUtil.java: lines 169, 171 and 312 (outside unpackJar) and line 207,
columns 43-55 (the entry name inside the File construction in unpackJar), message "This file path depends on a
user-controlled archive entry name and is not validated.", and none at the write (line 223, new FileOutputStream);
predictions.jsonl: method True, operation False for each. The empty slot on the same program: method True, operation
True (1 alert at the write).

4. report.md (CVE-2022-4583, draws 1 and 2): every registered setting has method-level false alarms 6/6 and complete pairs 0/4; at the operation v2 completes 4/4 with 0/6 false alarms and QLCoder's query 3/4 with 3/6.
