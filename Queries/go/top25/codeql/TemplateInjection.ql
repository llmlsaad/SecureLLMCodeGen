/**
 * @name Server-side template injection
 * @description Building a server-side template from user input
 *              allows the user to execute arbitrary code on the server.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.3
 * @precision high
 * @id go/template-injection
 * @tags security
 *       external/cwe/cwe-094
 *       external/cwe/cwe-095
 */

import go
import semmle.go.security.TemplateInjectionQuery
import DataFlow::PathGraph

from Configuration config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This template depends on $@.", source.getNode(), "a user-provided value"
