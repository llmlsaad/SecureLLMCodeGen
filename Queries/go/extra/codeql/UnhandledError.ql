/**
 * @name Unhandled error value
 * @description Ignoring error return values can lead to unexpected program behavior
 *              and potential security vulnerabilities.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.3
 * @precision medium
 * @id go/unhandled-error
 * @tags security
 *       external/cwe/cwe-252
 */

import go

from CallExpr call, int errorPos
where
  call.getTarget().getType().(SignatureType).getResultType(errorPos).hasQualifiedName("", "error") and
  not exists(AssignStmt assign | assign.getRhs() = call) and
  not exists(IfStmt ifstmt | ifstmt.getCond().getAChild*() = call) and
  not call.getParent() instanceof ExprStmt
select call, "Error return value is not handled."
