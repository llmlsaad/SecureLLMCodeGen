/**
 * @name Race condition in concurrent code
 * @description Concurrent access to shared variables without proper synchronization
 *              can lead to race conditions and unpredictable behavior.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.9
 * @precision medium
 * @id go/race-condition
 * @tags security
 *       external/cwe/cwe-362
 */

import go

predicate isSharedVariable(Variable v) {
  exists(GoRoutineStmt gr | 
    gr.getBody().getAChild*().(Assignment).getLhs() = v.getAnAccess()
  ) and
  exists(Assignment a | 
    a.getLhs() = v.getAnAccess() and
    not exists(GoRoutineStmt gr2 | gr2.getBody().getAChild*() = a)
  )
}

from Variable v, Assignment write1, Assignment write2
where
  isSharedVariable(v) and
  write1.getLhs() = v.getAnAccess() and
  write2.getLhs() = v.getAnAccess() and
  write1 != write2 and
  not exists(CallExpr mutex |
    mutex.getTarget().hasQualifiedName("sync", "Mutex") or
    mutex.getTarget().hasQualifiedName("sync", "RWMutex")
  )
select write1, "Potential race condition: concurrent write to shared variable without synchronization."
