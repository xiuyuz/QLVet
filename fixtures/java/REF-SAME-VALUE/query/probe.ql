/**
 * @name Input reaches an observation (reference-rule same-value probe host)
 * @description Review REF-001 to REF-003's neutral host: any File or String parameter (and the values a test reads
 *              anew) to the argument of `observe`, with the protection slot as its only barrier.
 * @kind path-problem
 * @problem.severity recommendation
 * @id lwt/reference-rule-same-value-probe
 */

import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dataflow.TaintTracking
import ContainmentGuard

module ProbeConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n.asParameter().getType() instanceof TypeFile or
    n.asParameter().getType() instanceof TypeString or
    n.asExpr().(MethodCall).getMethod().hasName(["next", "combine", "getFile"]) or
    n.asExpr().(FieldAccess).getField().hasName("current")
  }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall call | call.getMethod().hasName("observe") and n.asExpr() = call.getArgument(0))
  }

  predicate isBarrier(DataFlow::Node n) { isContainmentGuarded(n) }
}

module ProbeFlow = TaintTracking::Global<ProbeConfig>;

import ProbeFlow::PathGraph

from ProbeFlow::PathNode source, ProbeFlow::PathNode sink
where ProbeFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Input from $@ reaches an observation.", source.getNode(), "here"
