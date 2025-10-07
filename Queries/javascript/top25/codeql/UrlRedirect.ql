/**
 * @name URL redirection from remote source
 * @description URL redirection based on unvalidated user input
 *              may cause redirection to malicious web sites.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 6.1
 * @precision high
 * @id js/url-redirection
 * @tags security
 *       external/cwe/cwe-601
 */

import javascript
import semmle.javascript.security.dataflow.UrlRedirectionQuery
import DataFlow::PathGraph

from Configuration cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This URL redirection depends on a $@.", source.getNode(), "user-provided value"
