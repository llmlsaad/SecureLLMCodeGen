/**
 * @name Arbitrary file access during archive extraction ("Zip Slip")
 * @description Extracting files from a malicious archive without validating that the
 *              destination file path is within the destination directory can cause files
 *              outside the destination directory to be overwritten.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id go/zip-slip
 * @tags security
 *       external/cwe/cwe-022
 */

import go
import semmle.go.security.ZipSlipQuery
import DataFlow::PathGraph

from Configuration config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "This file extraction depends on $@.", source.getNode(), "a potentially untrusted archive entry"
