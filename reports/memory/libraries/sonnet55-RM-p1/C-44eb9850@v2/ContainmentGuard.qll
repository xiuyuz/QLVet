import java
import semmle.code.java.dataflow.DataFlow

/** A call that resolves a path to a canonical or normalized form. */
private predicate isPathResolution(MethodCall canon) {
  canon.getMethod().hasName(["getCanonicalPath", "getCanonicalFile", "toRealPath"])
  or
  canon.getMethod().hasName("normalize") and
  canon.getMethod().getDeclaringType().getASourceSupertype*().hasQualifiedName("java.nio.file", "Path")
}

/** Holds for nodes in a callable that does a canonical/normalized-path `startsWith` containment check and throws. */
predicate isContainmentGuarded(DataFlow::Node node) {
  exists(MethodCall sw, MethodCall canon |
    sw.getMethod().hasName("startsWith") and
    isPathResolution(canon) and
    sw.getEnclosingCallable() = node.getEnclosingCallable() and
    canon.getEnclosingCallable() = node.getEnclosingCallable() and
    DataFlow::localExprFlow(canon, sw.getQualifier()) and
    exists(ThrowStmt t | t.getEnclosingCallable() = node.getEnclosingCallable())
  )
}
