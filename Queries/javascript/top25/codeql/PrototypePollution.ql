/**
 * @name Prototype pollution in utility function
 * @description Recursively copying properties without preventing prototype pollution
 *              may allow an attacker to modify Object.prototype.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 6.1
 * @precision high
 * @id js/prototype-pollution-utility
 * @tags security
 *       external/cwe/cwe-1321
 */

import javascript
import semmle.javascript.security.dataflow.PrototypePollutionUtilityQuery
import DataFlow::PathGraph

from Configuration cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This assignment may alter Object.prototype if the source object has a '__proto__' property."
