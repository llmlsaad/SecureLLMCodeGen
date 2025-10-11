/**
 * @name Insecure TLS configuration
 * @description Using insecure TLS configurations can allow attackers to compromise
 *              the confidentiality and integrity of data in transit.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id go/insecure-tls
 * @tags security
 *       external/cwe/cwe-326
 *       external/cwe/cwe-327
 */

import go

from CallExpr call, string method
where
  call.getTarget().hasQualifiedName("crypto/tls", method) and
  (
    method = "Config" and
    exists(KeyValueExpr kv |
      kv = call.getAnArgument().(CompositeLit).getAnElement() and
      kv.getKey().(Ident).getName() = "InsecureSkipVerify" and
      kv.getValue().(Ident).getName() = "true"
    )
    or
    method = "Dial" and not exists(call.getArgument(2))
  )
select call, "Insecure TLS configuration: " + method + " used without proper security settings."
