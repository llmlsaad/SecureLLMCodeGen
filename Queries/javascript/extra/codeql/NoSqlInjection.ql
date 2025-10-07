/**
 * @name NoSQL injection
 * @description Building a NoSQL query from user-controlled sources is vulnerable to insertion of
 *              malicious code by the user.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.8
 * @precision high
 * @id js/nosql-injection
 * @tags security
 *       external/cwe/cwe-943
 */

import javascript
import semmle.javascript.security.dataflow.NosqlInjectionQuery
import DataFlow::PathGraph

from Configuration cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This NoSQL query depends on a $@.", source.getNode(), "user-provided value"
