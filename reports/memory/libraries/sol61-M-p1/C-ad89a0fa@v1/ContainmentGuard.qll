import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.controlflow.Guards
import semmle.code.java.security.PathSanitizer
import semmle.code.java.security.Sanitizers

private predicate isArchivePathResolver(MethodCall call) {
  call.getMethod().hasQualifiedName("org.codehaus.plexus.util", "FileUtils", "resolveFile") and
  call.getMethod().getNumberOfParameters() = 2
}

private predicate destinationRootCheck(Guard guard, Expr checkedFile, boolean branch) {
  branch = true and
  exists(MethodCall comparison, MethodCall destinationPath, MethodCall rootPath,
      MethodCall resolution |
    guard = comparison and
    comparison.getMethod().hasQualifiedName("java.lang", "String", "startsWith") and
    comparison.getMethod().getNumberOfParameters() = 1 and
    comparison.getQualifier() = destinationPath and
    comparison.getArgument(0) = rootPath and
    destinationPath.getMethod().hasQualifiedName("java.io", "File", "getAbsolutePath") and
    rootPath.getMethod().hasQualifiedName("java.io", "File", "getAbsolutePath") and
    checkedFile = destinationPath.getQualifier() and
    isArchivePathResolver(resolution) and
    DataFlow::localExprFlow(resolution, checkedFile) and
    DataFlow::localExprFlow(resolution.getArgument(0), rootPath.getQualifier())
  )
}

/** Holds for nodes excluded from archive pathname propagation. */
predicate isContainmentGuarded(DataFlow::Node node) {
  node instanceof PathInjectionSanitizer or
  node instanceof SimpleTypeSanitizer or
  node = DataFlow::BarrierGuard<destinationRootCheck/3>::getABarrierNode()
}
