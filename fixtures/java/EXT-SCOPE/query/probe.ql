/**
 * @name Entry name reaches a file operation (extension-scope probe host)
 * @description A minimal slot query for the extension-scope fixture: archive entry names to modelled file operations,
 *              with the protection slot as its only barrier.
 * @kind path-problem
 * @problem.severity error
 * @id lwt/extension-scope-probe
 */

import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dataflow.TaintTracking
private import semmle.code.java.dataflow.ExternalFlow
import ContainmentGuard

module ProbeConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    source.asExpr().(MethodCall).getMethod().hasQualifiedName("java.util.zip", "ZipEntry", "getName")
  }

  predicate isSink(DataFlow::Node sink) { sinkNode(sink, "path-injection") }

  predicate isBarrier(DataFlow::Node node) { isContainmentGuarded(node) }
}

module ProbeFlow = TaintTracking::Global<ProbeConfig>;

import ProbeFlow::PathGraph

from ProbeFlow::PathNode source, ProbeFlow::PathNode sink
where ProbeFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Entry name from $@ reaches a file operation.", source.getNode(),
  "this entry"
