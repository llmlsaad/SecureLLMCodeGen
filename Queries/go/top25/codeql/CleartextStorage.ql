/**
 * @name Cleartext storage of sensitive information
 * @description Storing sensitive information in cleartext can expose it to an attacker.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id go/cleartext-storage
 * @tags security
 *       external/cwe/cwe-312
 */

import go
import semmle.go.security.CleartextStorageQuery
import DataFlow::PathGraph

from Configuration config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This storage of sensitive data depends on $@.", source.getNode(), "sensitive data"
