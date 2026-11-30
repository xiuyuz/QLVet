import java
import semmle.code.java.dataflow.DataFlow

/** Holds for nodes in a callable that does a resolved/normalized-path `startsWith` containment check and throws. */
predicate isContainmentGuarded(DataFlow::Node node) {
  exists(MethodCall sw, MethodCall canon |
    sw.getMethod().hasName("startsWith") and
    canon.getMethod().hasName(["getCanonicalPath", "getCanonicalFile", "toRealPath", "normalize"]) and
    sw.getEnclosingCallable() = node.getEnclosingCallable() and
    canon.getEnclosingCallable() = node.getEnclosingCallable() and
    DataFlow::localExprFlow(canon, sw.getQualifier()) and
    exists(ThrowStmt t | t.getEnclosingCallable() = node.getEnclosingCallable())
  )
}
