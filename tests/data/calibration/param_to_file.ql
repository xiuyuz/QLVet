/**
 * @name Request parameter reaches File
 * @kind problem
 * @id lwt/calibration/param-to-file
 * @problem.severity warning
 */

import java
import semmle.code.java.dataflow.TaintTracking

module ParamToFileConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(MethodCall mc |
      mc.getMethod().hasName("getParameter") and
      mc.getMethod().getDeclaringType().getASupertype*().hasQualifiedName("javax.servlet", "ServletRequest") and
      n.asExpr() = mc
    )
  }

  predicate isSink(DataFlow::Node n) {
    exists(ClassInstanceExpr c | c.getConstructedType() instanceof TypeFile and n.asExpr() = c.getAnArgument())
  }
}

module ParamToFile = TaintTracking::Global<ParamToFileConfig>;

from DataFlow::Node src, DataFlow::Node sink
where ParamToFile::flow(src, sink)
select sink, "request parameter reaches File"
