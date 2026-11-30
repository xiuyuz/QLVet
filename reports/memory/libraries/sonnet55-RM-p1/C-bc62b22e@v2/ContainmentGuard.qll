import java
import semmle.code.java.dataflow.DataFlow

/** A call that resolves a path to a canonical or normalized form. */
private predicate resolvesPath(MethodCall mc) {
  mc.getMethod().hasName(["getCanonicalPath", "getCanonicalFile", "normalize", "toRealPath"])
}

/** Method call `resolved.startsWith(...)` where the qualifier is a canonical/normalized path. */
private predicate resolvedStartsWith(MethodCall startsWith) {
  startsWith.getMethod().hasName("startsWith") and
  exists(MethodCall q | q = startsWith.getQualifier() and resolvesPath(q))
}

/** Holds for nodes in a callable after an `if (!resolved.startsWith(..)) throw` check. */
predicate isContainmentGuarded(DataFlow::Node node) {
  exists(IfStmt ifs, MethodCall sw |
    resolvedStartsWith(sw) and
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
