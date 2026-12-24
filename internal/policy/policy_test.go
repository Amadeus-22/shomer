package policy

import (
	"testing"

	"github.com/NER-ELOHIM/shomer/internal/finding"
)

func sample() []finding.Finding {
	return []finding.Finding{
		{Severity: finding.Low, RuleID: "a"},
		{Severity: finding.High, RuleID: "b"},
		{Severity: finding.Critical, RuleID: "c"},
		{Severity: finding.Medium, RuleID: "d"},
	}
}

func TestBreaches(t *testing.T) {
	tests := []struct {
		name   string
		failOn finding.Severity
		want   int
	}{
		{"fail on high catches high and critical", finding.High, 2},
		{"fail on critical catches only critical", finding.Critical, 1},
		{"fail on low catches everything", finding.Low, 4},
		{"unknown gates nothing", finding.Unknown, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Policy{FailOn: tt.failOn}.Breaches(sample())
			if len(got) != tt.want {
				t.Errorf("Breaches = %d findings, want %d", len(got), tt.want)
			}
		})
	}
}

func TestBreachesEmptyInput(t *testing.T) {
	if got := (Policy{FailOn: finding.Low}).Breaches(nil); got != nil {
		t.Errorf("no findings should breach nothing, got %v", got)
	}
}
