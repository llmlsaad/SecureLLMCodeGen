/**
 * @name Hard-coded credentials
 * @description Credentials are hard coded in the source code of the application.
 * @kind problem
 * @problem.severity warning
 * @security-severity 9.8
 * @precision medium
 * @id go/hardcoded-credentials
 * @tags security
 *       external/cwe/cwe-798
 */

import go
import semmle.go.security.HardcodedCredentialsQuery

from HardcodedCredentials hc
select hc, "Hard-coded " + hc.getCredentialsKind() + "."
