import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.security.PathSanitizer

/** Recognizes the standard path-injection barriers, including canonical-path guards. */
predicate isContainmentGuarded(DataFlow::Node node) {
  node instanceof PathInjectionSanitizer
}
