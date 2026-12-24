// Package policy decides whether a set of findings should fail a build. It
// knows nothing about scanners: it sees only severities, so the rule for "fail
// the pipeline" lives in exactly one place and every scanner is judged alike.
package policy

import "github.com/NER-ELOHIM/shomer/internal/finding"

// Policy is the gate applied to a run's findings.
type Policy struct {
	// FailOn is the lowest severity that fails the build. finding.Unknown
	// means nothing fails: the run only reports.
	FailOn finding.Severity
}

// Breaches returns the findings at or above FailOn, in input order. It returns
// the findings rather than a bool so the caller can show exactly what failed
// the gate, not just that something did. An empty result (or FailOn Unknown)
// means the gate passes.
func (p Policy) Breaches(findings []finding.Finding) []finding.Finding {
	if p.FailOn == finding.Unknown {
		return nil
	}
	var out []finding.Finding
	for _, f := range findings {
		if f.Severity.AtLeast(p.FailOn) {
			out = append(out, f)
		}
	}
	return out
}
