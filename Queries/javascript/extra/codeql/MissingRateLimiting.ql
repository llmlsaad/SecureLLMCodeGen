/**
 * @name Missing rate limiting
 * @description Endpoints that perform expensive operations should implement rate limiting.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.3
 * @precision medium
 * @id js/missing-rate-limiting
 * @tags security
 *       external/cwe/cwe-770
 *       external/cwe/cwe-307
 */

import javascript

predicate isExpensiveOperation(CallExpr call) {
  call.getCalleeName().regexpMatch(".*hash.*|.*crypt.*|.*encrypt.*|.*decrypt.*|.*sign.*|.*verify.*") or
  call.getCalleeName().regexpMatch(".*query.*|.*find.*|.*search.*") and
  call.getReceiver().getType().hasQualifiedName("Database") or
  call.getCalleeName().regexpMatch(".*send.*mail.*|.*email.*")
}

from Express::RouteHandler handler, CallExpr expensiveCall
where
  expensiveCall.getEnclosingFunction() = handler.getAstNode() and
  isExpensiveOperation(expensiveCall) and
  not exists(CallExpr rateLimitCall |
    rateLimitCall.getEnclosingFunction() = handler.getAstNode() and
    rateLimitCall.getCalleeName().regexpMatch(".*rate.*limit.*|.*throttle.*")
  )
select handler, "This route handler performs expensive operations but lacks rate limiting."
