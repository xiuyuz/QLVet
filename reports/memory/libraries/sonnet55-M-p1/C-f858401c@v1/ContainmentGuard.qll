import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.security.PathSanitizer

/**
 * A callable containing a canonical-path containment check:
 * `if (... && !x.getCanonicalPath().startsWith(y.getCanonicalPath())) throw ...;`
 */
predicate callableHasCanonicalGuard(Callable c) {
  exists(MethodCall sw, MethodCall canon, IfStmt ifs |
    sw.getMethod().hasName("startsWith") and
    canon.getMethod().hasName(["getCanonicalPath", "getCanonicalFile"]) and
    canon = sw.getQualifier() and
    ifs.getCondition().getAChildExpr*() = sw and
    exists(ThrowStmt t | t.getEnclosingStmt*() = ifs.getThen()) and
    ifs.getEnclosingCallable() = c
  )
}

/** Holds if the node is considered protected by a containment check. */
predicate isContainmentGuarded(DataFlow::Node node) {
  node instanceof PathInjectionSanitizer or
  callableHasCanonicalGuard(node.getEnclosingCallable())
}
