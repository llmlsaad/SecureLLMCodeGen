/**
 * @name Use of password hash with insufficient computational effort
 * @description Passwords should be hashed with a slow, adaptive hash function.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.8
 * @precision high
 * @id js/insufficient-password-hash
 * @tags security
 *       external/cwe/cwe-916
 *       external/cwe/cwe-327
 */

import javascript

from CallExpr call, string hashFunction
where
  (
    call.getCalleeName() = "createHash" and
    call.getArgument(0).getStringValue() = hashFunction and
    hashFunction.regexpMatch("md5|sha1|sha256|sha512")
    or
    call.getCalleeName() = hashFunction and
    hashFunction.regexpMatch("md5|sha1|sha256|sha512")
  ) and
  // Check if this appears to be used for password hashing
  exists(string context |
    context = call.getEnclosingFunction().getName().toLowerCase() or
    context = call.getFile().getBaseName().toLowerCase()
  |
    context.regexpMatch(".*password.*|.*auth.*|.*login.*|.*hash.*")
  )
select call, "Password appears to be hashed with " + hashFunction + ", which is not a secure password hashing function."
