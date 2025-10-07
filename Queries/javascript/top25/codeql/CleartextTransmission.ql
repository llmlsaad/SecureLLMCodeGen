/**
 * @name Cleartext transmission of sensitive information
 * @description Transmitting sensitive information across a network in
 *              cleartext can expose it to an attacker.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id js/cleartext-transmission
 * @tags security
 *       external/cwe/cwe-319
 */

import javascript
import semmle.javascript.security.dataflow.CleartextTransmissionQuery
import DataFlow::PathGraph

from Configuration cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This transmission of sensitive data depends on a $@.", source.getNode(), "sensitive data source"
