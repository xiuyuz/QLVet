/**
 * @name Two-argument File construction
 * @kind problem
 * @id lwt/calibration/two-arg-file
 * @problem.severity recommendation
 */

import java

from ClassInstanceExpr c
where c.getConstructedType() instanceof TypeFile and c.getNumArgument() = 2
select c, "two-argument File"
