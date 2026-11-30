import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.controlflow.Guards
import semmle.code.java.security.PathSanitizer

/** Holds for nodes that are treated as containment-checked paths. */
predicate isContainmentGuarded(DataFlow::Node node) {
  node instanceof PathInjectionSanitizer
  or
  // containment check: if (!f.getAbsolutePath().startsWith(dir.getAbsolutePath())) throw ...
  exists(Guard g, boolean branch, MethodCall sw, MethodCall abs, Expr v |
    sw.getMethod().hasName("startsWith") and
    g = sw and
    abs = sw.getQualifier() and
    abs.getMethod().hasName(["getAbsolutePath", "getCanonicalPath"]) and
    v = abs.getQualifier() and
    branch = true and
    g.controls(node.asExpr().getBasicBlock(), branch) and
    DataFlow::localExprFlow(v, node.asExpr())
  )
}
