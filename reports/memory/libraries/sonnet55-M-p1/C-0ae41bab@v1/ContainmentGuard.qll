/** Reusable notion of a path that is guarded by a symbolic link check. */

import java
import semmle.code.java.dataflow.DataFlow

/**
 * Holds if `node` is in a callable that also calls `Files.isSymbolicLink`,
 * so the write is considered guarded.
 */
predicate isContainmentGuarded(DataFlow::Node node) {
  exists(MethodCall chk |
    chk.getMethod().hasName(["isSymbolicLink"]) and
    chk.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Files") and
    chk.getEnclosingCallable() = node.getEnclosingCallable()
  )
}
