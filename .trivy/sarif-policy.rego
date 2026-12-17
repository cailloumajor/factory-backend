# Vulnerabilities reported to GitHub code scanning: those with a fix, whatever
# their severity, since rebuilding the image fixes them, and the high and
# critical ones without fix, to be aware of them. The other ones, low and
# medium without fix, cannot be acted on.
package trivy

import rego.v1

default ignore := false

ignore if {
	input.Status != "fixed"
	not input.Severity in {"HIGH", "CRITICAL"}
}
