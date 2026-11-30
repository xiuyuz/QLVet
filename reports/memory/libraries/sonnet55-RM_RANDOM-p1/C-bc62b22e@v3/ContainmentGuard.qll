import java
import semmle.code.java.dataflow.DataFlow

/** Method call `x.<canonicalising call>.startsWith(...)`, on a String or a Path. */
private predicate canonicalStartsWith(MethodCall startsWith) {
  startsWith.getMethod().hasName("startsWith") and
  startsWith
      .getQualifier()
      .(MethodCall)
      .getMethod()
      .hasName(["getCanonicalPath", "getCanonicalFile", "normalize", "toRealPath"])
}

/** Holds for nodes in a callable after an `if (!canonical.startsWith(..)) throw` check. */
predicate isContainmentGuarded(DataFlow::Node node) {
  exists(IfStmt ifs, MethodCall sw |
    canonicalStartsWith(sw) and
    sw.getAnEnclosingStmt() = ifs and
    ifs.getCondition().(LogNotExpr).getExpr() = sw and
    (
      ifs.getThen() instanceof ThrowStmt
      or
      ifs.getThen().(BlockStmt).getAStmt() instanceof ThrowStmt
    ) and
    ifs.getEnclosingCallable() = node.getEnclosingCallable() and
    ifs.getLocation().getEndLine() <= node.asExpr().getLocation().getStartLine()
  )
}
