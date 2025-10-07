/**
 * @name Use of a broken or risky cryptographic algorithm
 * @description Using broken or weak cryptographic algorithms can compromise security.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision high
 * @id js/weak-cryptographic-algorithm
 * @tags security
 *       external/cwe/cwe-327
 */

import javascript
import semmle.javascript.security.WeakCryptographyQuery

from WeakCryptographicOperation op
select op, "This " + op.getAlgorithmName() + " cryptographic operation is " + op.getWeaknessDescription() + "."
