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


/** Relates a pathname to its normalized absolute Path representation. */
private predicate absoluteNormalizedPath(Expr text, Expr path) {
  exists(ClassInstanceExpr file, MethodCall conversion, MethodCall absolute,
    MethodCall normalized |
    file.getConstructedType().hasQualifiedName("java.io", "File") and
    not exists(file.getArgument(1)) and
    text = file.getArgument(0) and
    conversion.getMethod().hasQualifiedName("java.io", "File", "toPath") and
    DataFlow::localExprFlow(file, conversion.getQualifier()) and
    absolute.getMethod().hasQualifiedName("java.nio.file", "Path", "toAbsolutePath") and
    DataFlow::localExprFlow(conversion, absolute.getQualifier()) and
    normalized.getMethod().hasQualifiedName("java.nio.file", "Path", "normalize") and
    DataFlow::localExprFlow(absolute, normalized.getQualifier()) and
    DataFlow::localExprFlow(normalized, path)
  )
}

/** Matches repeated filename reads on the same metadata object. */
private predicate sameEntryText(Expr first, Expr second) {
  hasCommonLocalValue(first, second)
  or
  exists(MethodCall firstRead, MethodCall secondRead |
    DataFlow::localExprFlow(firstRead, first) and
    DataFlow::localExprFlow(secondRead, second) and
    firstRead.getMethod() = secondRead.getMethod() and
    firstRead.getMethod().hasName("getFileName") and
    not exists(firstRead.getArgument(0)) and
    not exists(secondRead.getArgument(0)) and
    hasCommonLocalValue(firstRead.getQualifier(), secondRead.getQualifier())
  )
}

/** A component-aware comparison of normalized absolute paths. */
private predicate normalizedDestinationCheck(Guard guard, AddExpr destination) {
  exists(MethodCall comparison, Expr text, Expr root |
    guard = comparison and
    comparison.getMethod().hasQualifiedName("java.nio.file", "Path", "startsWith") and
    comparison.getMethod().getParameter(0).getType().(RefType).hasQualifiedName("java.nio.file", "Path") and
    not exists(comparison.getArgument(1)) and
    absoluteNormalizedPath(text, comparison.getQualifier()) and
    absoluteNormalizedPath(root, comparison.getArgument(0)) and
    DataFlow::localExprFlow(destination, text) and
    hasCommonLocalValue(root, destination.getLeftOperand())
  )
}

/** Limits recognition to subsequent constructions with the checked components. */
private predicate normalizedDestinationUse(DataFlow::Node node) {
  exists(Guard guard, AddExpr destination, Expr use |
    normalizedDestinationCheck(guard, destination) and
    node.asExpr() = use and
    guard.controls(use.getBasicBlock(), true) and
    (
      hasCommonLocalValue(destination, use)
      or
      hasCommonLocalValue(destination.getLeftOperand(), use.(AddExpr).getLeftOperand()) and
      sameEntryText(destination.getRightOperand(), use.(AddExpr).getRightOperand())
    )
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
  normalizedDestinationUse(node)
}

