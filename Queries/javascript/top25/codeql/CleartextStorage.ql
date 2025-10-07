/**
 * @name Cleartext storage of sensitive information
 * @description Storing sensitive information in cleartext can expose it to an attacker.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id js/cleartext-storage
 * @tags security
 *       external/cwe/cwe-312
 */

import javascript
import semmle.javascript.security.dataflow.CleartextStorageQuery
import DataFlow::PathGraph

from Configuration cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This storage of sensitive data depends on a $@.", source.getNode(), "sensitive data source"
