/**
 * @name XML bomb
 * @description Parsing user input as an XML document without configuring the parser
 *              to limit resource consumption can lead to denial of service attacks.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision high
 * @id go/xml-bomb
 * @tags security
 *       external/cwe/cwe-776
 *       external/cwe/cwe-400
 */

import go
import semmle.go.security.XmlBombQuery
import DataFlow::PathGraph

from Configuration config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "XML parsing depends on $@.", source.getNode(), "a user-provided value"
