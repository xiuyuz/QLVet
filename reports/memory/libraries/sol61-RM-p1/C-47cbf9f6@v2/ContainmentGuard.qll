import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.controlflow.Guards
import semmle.code.java.security.PathSanitizer

/**
 * Two reads of a local value need not flow into one another. In particular,
 * the root read in the comparison check occurs after the root read in the path
 * concatenation. Match their common value-flow origin instead of requiring
 * backwards flow. Value flow deliberately excludes taint-only transformations.
 * Parameter and SSA merge nodes can serve as the origin, as well as expressions.
 */
private predicate hasCommonLocalValue(Expr first, Expr second) {
  first.getEnclosingCallable() = second.getEnclosingCallable() and
  exists(DataFlow::Node origin |
    DataFlow::localFlow(origin, DataFlow::exprNode(first)) and
    DataFlow::localFlow(origin, DataFlow::exprNode(second))
  )
}

/**
 * Recognize a canonical destination comparison check on its true branch.
 * Both operands must be canonical paths, and the compared root must be the
 * root used to construct the checked destination. The guard tracks subsequent
 * uses of that value while respecting control flow and reassignment.
 * A string comparison comparison can still accept sibling directory names.
 */
private predicate canonicalDestinationCheck(Guard guard, Expr checked, boolean branch) {
  branch = true and
  exists(MethodCall comparison, MethodCall destinationCanonical, MethodCall rootCanonical,
    ClassInstanceExpr destinationFile, ClassInstanceExpr rootFile, AddExpr destination |
    guard = comparison and
    comparison.getMethod().hasQualifiedName("java.lang", "String", "startsWith") and
    not exists(comparison.getArgument(1)) and
    comparison.getQualifier() = destinationCanonical and
    comparison.getArgument(0) = rootCanonical and
    destinationCanonical.getMethod().hasQualifiedName("java.io", "File", "getCanonicalPath") and
    rootCanonical.getMethod().hasQualifiedName("java.io", "File", "getCanonicalPath") and
    destinationCanonical.getQualifier() = destinationFile and
    rootCanonical.getQualifier() = rootFile and
    destinationFile.getConstructedType().hasQualifiedName("java.io", "File") and
    rootFile.getConstructedType().hasQualifiedName("java.io", "File") and
    not exists(destinationFile.getArgument(1)) and
    not exists(rootFile.getArgument(1)) and
    checked = destinationFile.getArgument(0) and
    DataFlow::localExprFlow(destination, checked) and
    hasCommonLocalValue(rootFile.getArgument(0), destination.getLeftOperand())
  )
}

/** Equivalent pathname expressions, including repeated property reads. */
private predicate samePathText(Expr first, Expr second) {
  hasCommonLocalValue(first, second)
  or
  exists(AddExpr left, AddExpr right |
    DataFlow::localExprFlow(left, first) and
    DataFlow::localExprFlow(right, second) and
    samePathText(left.getLeftOperand(), right.getLeftOperand()) and
    samePathText(left.getRightOperand(), right.getRightOperand())
  )
  or
  exists(MethodCall left, MethodCall right |
    DataFlow::localExprFlow(left, first) and
    DataFlow::localExprFlow(right, second) and
    left.getMethod() = right.getMethod() and
    left.getMethod().getName().matches("get%") and
    not exists(left.getArgument(0)) and
    not exists(right.getArgument(0)) and
    hasCommonLocalValue(left.getQualifier(), right.getQualifier())
  )
}

/** A normalized absolute Path obtained from a File pathname. */
private predicate normalizedAbsolutePath(Expr path, Expr text) {
  exists(MethodCall normalize, MethodCall absolute, MethodCall toPath, ClassInstanceExpr file |
    DataFlow::localExprFlow(normalize, path) and
    normalize.getMethod().hasQualifiedName("java.nio.file", "Path", "normalize") and
    DataFlow::localExprFlow(absolute, normalize.getQualifier()) and
    absolute.getMethod().hasQualifiedName("java.nio.file", "Path", "toAbsolutePath") and
    DataFlow::localExprFlow(toPath, absolute.getQualifier()) and
    toPath.getMethod().hasQualifiedName("java.io", "File", "toPath") and
    DataFlow::localExprFlow(file, toPath.getQualifier()) and
    file.getConstructedType().hasQualifiedName("java.io", "File") and
    not exists(file.getArgument(1)) and
    text = file.getArgument(0)
  )
}

/** The successful comparison must govern later uses of the same destination. */
private predicate normalizedDestinationCheck(Guard guard, Expr checked, boolean branch) {
  branch = true and
  exists(MethodCall comparison, Expr destinationText, Expr rootText, AddExpr destination |
    guard = comparison and
    comparison.getMethod().hasQualifiedName("java.nio.file", "Path", "startsWith") and
    normalizedAbsolutePath(comparison.getQualifier(), destinationText) and
    normalizedAbsolutePath(comparison.getArgument(0), rootText) and
    samePathText(destination, destinationText) and
    hasCommonLocalValue(rootText, destination.getLeftOperand()) and
    samePathText(destination, checked)
  )
}

/** Exact path matching, basename extraction, and destination-specific guarded uses. */
predicate isContainmentGuarded(DataFlow::Node node) {
  node instanceof ExactPathMatchSanitizer
  or
  exists(MethodCall call |
    call.getMethod().hasQualifiedName("java.io", "File", "getName") and
    node.asExpr() = call
  )
  or
  node = DataFlow::BarrierGuard<canonicalDestinationCheck/3>::getABarrierNode()
  or
  exists(Guard guard, Expr checked |
    normalizedDestinationCheck(guard, checked, true) and
    guard.controls(checked.getBasicBlock(), true) and
    node.asExpr() = checked
  )
}
