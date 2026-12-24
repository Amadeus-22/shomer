// Package finding is the one shape every scanner reports in. Trivy, Gitleaks and
// any scanner added later translate their own output into a Finding, so the
// policy and the report never learn which tool produced what. It is the seam
// that keeps the scanners orthogonal to everything downstream.
package finding

import "strings"

// Severity orders findings from least to most urgent. Unknown sorts lowest so a
// scanner that cannot classify a result never trips a policy by accident.
type Severity int

const (
	Unknown Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = map[Severity]string{
	Unknown:  "unknown",
	Low:      "low",
	Medium:   "medium",
	High:     "high",
	Critical: "critical",
}

// String gives the lowercase name used in output and on the command line.
func (s Severity) String() string {
	if name, ok := severityNames[s]; ok {
		return name
	}
	return "unknown"
}

// AtLeast reports whether s is as urgent as floor. A policy of "fail on high"
// is s.AtLeast(High), which is also true for Critical.
func (s Severity) AtLeast(floor Severity) bool { return s >= floor }

// MarshalJSON writes the severity as its name ("high"), not its ordinal, so the
// JSON reads the same as the counts map and the mevaser reporter shows words.
func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(`"` + s.String() + `"`), nil
}

// UnmarshalJSON accepts a severity name, keeping the JSON round-trippable.
func (s *Severity) UnmarshalJSON(b []byte) error {
	*s = ParseSeverity(strings.Trim(string(b), `"`))
	return nil
}

// ParseSeverity reads a severity name, case-insensitively. An empty or
// unrecognized value is Unknown, so callers can treat "unset" and "unknown"
// alike instead of handling a separate error on every lookup.
func ParseSeverity(s string) Severity {
	for sev, name := range severityNames {
		if strings.EqualFold(s, name) {
			return sev
		}
	}
	return Unknown
}

// Finding is one normalized result: which scanner found it, the rule it maps
// to, how urgent it is, and where. Location is a scanner-defined anchor such as
// "go.mod" or "file.go:42"; it is free text because a secret, a dependency and
// a misconfiguration do not share one coordinate system.
type Finding struct {
	Scanner  string   `json:"scanner"`
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Location string   `json:"location,omitempty"`
	Message  string   `json:"message,omitempty"`
}
