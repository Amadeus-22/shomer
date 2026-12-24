// Package report turns a run into output. It writes a JSON summary (for the
// Python reporter and for history) and a short text table (for the terminal and
// the CI log). Output format is deliberately separate from scanning and policy:
// a new format is a new function here, nothing upstream changes.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/Amadeus-22/shomer/internal/finding"
	"github.com/Amadeus-22/shomer/internal/runner"
)

// Summary is the JSON shomer emits. Counts are by severity name so a reader
// (the Python report, a dashboard) needs no knowledge of the severity ordering.
type Summary struct {
	Target   string            `json:"target"`
	Total    int               `json:"total"`
	Counts   map[string]int    `json:"counts"`
	Failed   bool              `json:"failed"`
	Skipped  []string          `json:"skipped,omitempty"`
	Errors   map[string]string `json:"errors,omitempty"`
	Findings []finding.Finding `json:"findings"`
}

// Build assembles a Summary from a run and the policy outcome.
func Build(target string, res runner.Result, breaches []finding.Finding) Summary {
	counts := map[string]int{}
	for _, f := range res.Findings {
		counts[f.Severity.String()]++
	}
	errs := map[string]string{}
	for name, err := range res.Errors {
		errs[name] = err.Error()
	}
	if len(errs) == 0 {
		errs = nil
	}
	return Summary{
		Target:   target,
		Total:    len(res.Findings),
		Counts:   counts,
		Failed:   len(breaches) > 0,
		Skipped:  res.Skipped,
		Errors:   errs,
		Findings: res.Findings,
	}
}

// JSON writes the summary as indented JSON.
func JSON(w io.Writer, s Summary) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

// Text writes a short human summary: the severity tally, then one line per
// finding, most severe first (the runner already sorted them).
func Text(w io.Writer, s Summary) {
	fmt.Fprintf(w, "shomer: %d finding(s) in %s\n", s.Total, s.Target)
	for _, sev := range severityOrder(s.Counts) {
		fmt.Fprintf(w, "  %-9s %d\n", sev, s.Counts[sev])
	}
	for _, f := range s.Findings {
		where := f.Location
		if where == "" {
			where = "-"
		}
		fmt.Fprintf(w, "  [%-8s] %-8s %s (%s)\n", f.Severity, f.Scanner, f.Title, where)
	}
	for _, name := range s.Skipped {
		fmt.Fprintf(w, "  skipped: %s (tool not installed)\n", name)
	}
	if s.Failed {
		fmt.Fprintln(w, "RESULT: FAIL (policy breached)")
	} else {
		fmt.Fprintln(w, "RESULT: PASS")
	}
}

// severityOrder lists the severities present, most severe first.
func severityOrder(counts map[string]int) []string {
	order := []string{"critical", "high", "medium", "low", "unknown"}
	var out []string
	for _, s := range order {
		if _, ok := counts[s]; ok {
			out = append(out, s)
		}
	}
	// Any name not in the canonical order (future-proofing) goes last, sorted.
	var extra []string
	for name := range counts {
		found := false
		for _, s := range order {
			if s == name {
				found = true
				break
			}
		}
		if !found {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}
