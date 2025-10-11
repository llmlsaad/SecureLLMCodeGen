/**
 * @name Cleartext transmission of sensitive information
 * @description Transmitting sensitive information across a network in
 *              cleartext can expose it to an attacker.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id go/cleartext-transmission
 * @tags security
 *       external/cwe/cwe-319
 */

import go
import semmle.go.security.CleartextTransmissionQuery
import DataFlow::PathGraph

from Configuration config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This transmission of sensitive data depends on $@.", source.getNode(), "sensitive data"
