import java
import semmle.code.java.controlflow.Guards
import semmle.code.java.dataflow.SSA
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.security.PathSanitizer

/**
 * A canonical File converted to a Path retains normalized path components.
 * Path.startsWith(Path) respects component boundaries, unlike String.startsWith.
 */
private predicate canonicalFilePath(Expr path, Expr file) {
  exists(MethodCall toPath, MethodCall canonical |
    path = toPath and
    toPath.getMethod().hasQualifiedName("java.io", "File", "toPath") and
    toPath.getQualifier() = canonical and
    canonical.getMethod().hasQualifiedName("java.io", "File", "getCanonicalFile") and
    file = canonical.getQualifier()
  )
}

/** Only the accepting branch validates the destination used by the sink. */
private predicate containmentGuard(Guard guard, Expr checked, boolean branch) {
  exists(MethodCall prefix, Expr destination, Expr root |
    guard = prefix and
    branch = true and
    prefix.getMethod().getDeclaringType().getAnAncestor().hasQualifiedName("java.nio.file", "Path") and
    prefix.getMethod().hasName("startsWith") and
    prefix.getMethod().getParameter(0).getType().(RefType).hasQualifiedName("java.nio.file", "Path") and
    canonicalFilePath(prefix.getQualifier(), destination) and
    canonicalFilePath(prefix.getArgument(0), root) and
    checked = destination
  )
}

/**
 * Two reads must refer to the same SSA definition. Matching only the Java
 * variable name would incorrectly validate values assigned after the check.
 */
private predicate sameValidatedValue(Expr a, Expr b) {
  a = b
  or
  exists(SsaVariable definition |
    a = definition.getAUse() and b = definition.getAUse()
  )
}

/** Accept both constant folding and the explicit unary-minus AST for -1. */
private predicate minusOne(Expr e) {
  e.(CompileTimeConstantExpr).getIntValue() = -1
  or
  e.(MinusExpr).getExpr().(IntegerLiteral).getIntValue() = 1
}

/**
 * Match the entire rejection check. The prefix test is a partial
 * mitigation: sibling-prefix collisions remain a separate CWE-23 concern.
 *
 * Keep the condition as an AST expression, rather than requiring a single
 * false CFG edge for a short-circuit conjunction.
 */
private predicate rejectionValidation(IfStmt validation, Expr checked, Expr name) {
  exists(
    AndLogicalExpr condition, NEExpr dots, MethodCall index, MethodCall prefix,
    MethodCall destinationPath, MethodCall rootPath, ThrowStmt rejection
  |
    validation.getCondition() = condition and
    condition.getLeftOperand() = dots and
    dots.getAnOperand() = index and
    minusOne(dots.getAnOperand()) and
    index.getMethod().hasQualifiedName("java.lang", "String", "indexOf") and
    index.getMethod().getNumberOfParameters() = 1 and
    index.getArgument(0).(StringLiteral).getValue() = ".." and
    name = index.getQualifier() and
    condition.getRightOperand().(LogNotExpr).getExpr() = prefix and
    prefix.getMethod().hasQualifiedName("java.lang", "String", "startsWith") and
    prefix.getMethod().getNumberOfParameters() = 1 and
    prefix.getQualifier() = destinationPath and
    prefix.getArgument(0) = rootPath and
    destinationPath.getMethod().hasQualifiedName("java.io", "File", "getCanonicalPath") and
    rootPath.getMethod().hasQualifiedName("java.io", "File", "getCanonicalPath") and
    checked = destinationPath.getQualifier() and
    // Require an unconditional exceptional exit, not a nested/logging check.
    (
      validation.getThen() = rejection
      or
      validation.getThen().(BlockStmt).getNumStmt() = 1 and
      validation.getThen().(BlockStmt).getStmt(0) = rejection
    ) and
    exists(ConstructorCall destination, Expr origin |
      destination.getConstructedType().hasQualifiedName("java.io", "File") and
      count(destination.getAnArgument()) = 2 and
      DataFlow::localExprFlow(destination, checked) and
      (
        sameValidatedValue(name, destination.getArgument(1))
        or
        TaintTracking::localExprTaint(origin, name) and
        TaintTracking::localExprTaint(origin, destination.getArgument(1))
      )
    )
  )
}

/** Retain logical guard modeling when the CFG can establish acceptance. */
private predicate rejectionExtractionGuard(Guard guard, Expr checked, boolean branch) {
  exists(IfStmt validation, Expr name |
    rejectionValidation(validation, checked, name) and
    guard = validation.getCondition() and branch = false
  )
}

/**
 * An immediate throw in an earlier sibling statement prevents every later
 * statement in that block from running on rejection. This also handles the
 * merge of the two accepting short-circuit paths without needing either
 * individual accepting edge to dominate the write.
 *
 * Use the exact checked SSA definition and the same callable. A reassignment,
 * a check in a different branch, or a caught throw cannot validate this use.
 */
private predicate rejectionValidatedUse(Expr use) {
  exists(IfStmt validation, Expr checked, Expr name, BlockStmt block, Stmt later |
    rejectionValidation(validation, checked, name) and
    validation.getParent() = block and
    later.getParent() = block and
    later.getIndex() > validation.getIndex() and
    use.getEnclosingStmt().getEnclosingStmt*() = later and
    use.getEnclosingCallable() = validation.getEnclosingCallable() and
    sameValidatedValue(checked, use)
  )
}

/** Holds for nodes accepted by containment or extraction validation. */
predicate isContainmentGuarded(DataFlow::Node node) {
  node instanceof ExactPathMatchSanitizer
  or
  node = DataFlow::BarrierGuard<containmentGuard/3>::getABarrierNode()
  or
  node = DataFlow::BarrierGuard<rejectionExtractionGuard/3>::getABarrierNode()
  or
  rejectionValidatedUse(node.asExpr())
}
