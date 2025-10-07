/**
 * @name Failure to use secure cookies
 * @description Insecure cookies may be sent in cleartext, which makes them vulnerable to
 *              interception.
 * @kind problem
 * @problem.severity error
 * @security-severity 5.0
 * @precision high
 * @id js/insecure-cookie
 * @tags security
 *       external/cwe/cwe-614
 */

import javascript
import semmle.javascript.security.InsecureCookieQuery

from InsecureCookie cookie
select cookie, "Cookie is set without the 'secure' flag."
