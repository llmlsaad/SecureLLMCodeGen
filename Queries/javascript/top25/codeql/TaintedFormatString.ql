/**
 * @name Uncontrolled format string
 * @description Using externally controlled format strings in printf-style functions can lead to
 *              buffer overflows or data representation problems.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.3
 * @precision high
 * @id js/tainted-format-string
 * @tags security
 *       external/cwe/cwe-134
 */

import javascript
import semmle.javascript.security.dataflow.TaintedFormatStringQuery
import DataFlow::PathGraph

from Configuration cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This format string depends on a $@.", source.getNode(), "user-provided value"
