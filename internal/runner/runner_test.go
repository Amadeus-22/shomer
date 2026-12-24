package runner

import (
	"context"
	"errors"
	"testing"

	"github.com/Amadeus-22/shomer/internal/finding"
	"github.com/Amadeus-22/shomer/internal/scanner"
)

// fake is a runner-local Scanner so these tests do not depend on any real tool.
type fake struct {
	name      string
	available bool
	findings  []finding.Finding
	err       error
}

func (f fake) Name() string    { return f.name }
func (f fake) Available() bool { return f.available }
func (f fake) Scan(context.Context, string) ([]finding.Finding, error) {
	return f.findings, f.err
}

func TestRunAggregatesAndSorts(t *testing.T) {
	scanners := []scanner.Scanner{
		fake{name: "a", available: true, findings: []finding.Finding{
			{Scanner: "a", RuleID: "low", Severity: finding.Low},
			{Scanner: "a", RuleID: "crit", Severity: finding.Critical},
		}},
		fake{name: "b", available: true, findings: []finding.Finding{
			{Scanner: "b", RuleID: "high", Severity: finding.High},
		}},
	}
	res := Run(context.Background(), scanners, ".")
	if len(res.Findings) != 3 {
		t.Fatalf("want 3 findings, got %d", len(res.Findings))
	}
	// Most severe first.
	if res.Findings[0].Severity != finding.Critical || res.Findings[2].Severity != finding.Low {
		t.Errorf("findings not sorted most-severe-first: %+v", res.Findings)
	}
}

func TestRunSkipsUnavailable(t *testing.T) {
	scanners := []scanner.Scanner{
		fake{name: "present", available: true},
		fake{name: "missing", available: false},
	}
	res := Run(context.Background(), scanners, ".")
	if len(res.Skipped) != 1 || res.Skipped[0] != "missing" {
		t.Errorf("want 'missing' skipped, got %v", res.Skipped)
	}
}

func TestRunRecordsErrorsButKeepsGoing(t *testing.T) {
	boom := errors.New("boom")
	scanners := []scanner.Scanner{
		fake{name: "broken", available: true, err: boom},
		fake{name: "ok", available: true, findings: []finding.Finding{
			{Scanner: "ok", RuleID: "x", Severity: finding.Medium},
		}},
	}
	res := Run(context.Background(), scanners, ".")
	if res.Errors["broken"] == nil {
		t.Error("broken scanner's error was not recorded")
	}
	if len(res.Findings) != 1 {
		t.Errorf("the working scanner's finding should survive, got %d", len(res.Findings))
	}
}
