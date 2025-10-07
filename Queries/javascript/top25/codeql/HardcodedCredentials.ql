/**
 * @name Hard-coded credentials
 * @description Credentials are hard coded in the source code of the application.
 * @kind problem
 * @problem.severity warning
 * @security-severity 9.8
 * @precision medium
 * @id js/hardcoded-credentials
 * @tags security
 *       external/cwe/cwe-798
 */

import javascript
import semmle.javascript.security.HardcodedCredentialsQuery

from HardcodedCredentials hc
select hc, "Hard-coded " + hc.getCredentialsKind() + "."
