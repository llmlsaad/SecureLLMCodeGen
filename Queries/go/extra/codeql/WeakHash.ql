/**
 * @name Use of weak cryptographic hash
 * @description Using weak cryptographic hash functions like MD5 or SHA1 can compromise security.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision high
 * @id go/weak-hash
 * @tags security
 *       external/cwe/cwe-327
 */

import go

from CallExpr call, string hashFunc
where
  call.getTarget().hasQualifiedName("crypto", hashFunc) and
  hashFunc.regexpMatch("md5|sha1") and
  hashFunc != "sha256" and hashFunc != "sha512"
  or
  call.getTarget().hasQualifiedName("crypto/md5", _)
  or
  call.getTarget().hasQualifiedName("crypto/sha1", _)
select call, "Use of weak cryptographic hash function: " + hashFunc + "."
