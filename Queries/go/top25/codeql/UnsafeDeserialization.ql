/**
 * @name Deserialization of user-controlled data
 * @description Deserializing user-controlled data may allow attackers to
 *              execute arbitrary code.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id go/unsafe-deserialization
 * @tags security
 *       external/cwe/cwe-502
 */

import go
import semmle.go.security.UnsafeDeserializationQuery
import DataFlow::PathGraph

from Configuration config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "Unsafe deserialization depends on $@.", source.getNode(), "a user-provided value"
