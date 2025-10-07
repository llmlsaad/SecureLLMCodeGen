/**
 * @name Failure to use HTTPS URLs
 * @description Non-HTTPS connections can be intercepted by third parties.
 * @kind problem
 * @problem.severity warning
 * @security-severity 8.1
 * @precision high
 * @id js/non-https-url
 * @tags security
 *       external/cwe/cwe-319
 *       external/cwe/cwe-494
 *       external/cwe/cwe-829
 */

import javascript

from StringLiteral url
where
  url.getValue().regexpMatch("http://.*") and
  not url.getValue().regexpMatch("http://localhost.*") and
  not url.getValue().regexpMatch("http://127\\.0\\.0\\.1.*") and
  not url.getValue().regexpMatch("http://\\[::1\\].*")
select url, "HTTP URL may be vulnerable to interception."
