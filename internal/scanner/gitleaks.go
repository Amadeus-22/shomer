package scanner

import (
	"context"
	"encoding/json"

	"github.com/NER-ELOHIM/shomer/internal/finding"
)

func init() { Register(&gitleaksScanner{}) }

// gitleaksScanner runs Gitleaks to find committed secrets. A leaked secret is
// always treated as Critical: Gitleaks does not grade its own findings, and a
// live credential in history is the worst case by default. This is the second
// scanner, and it exists to prove the seam — it shares the interface, the exec
// helper and the Finding shape with Trivy, and touches no other package.
type gitleaksScanner struct{}

func (gitleaksScanner) Name() string    { return "gitleaks" }
func (gitleaksScanner) Available() bool { return toolAvailable("gitleaks") }

func (s gitleaksScanner) Scan(ctx context.Context, target string) ([]finding.Finding, error) {
	// --report-format json to stdout; --no-banner keeps stdout pure JSON.
	out, err := runTool(ctx, "gitleaks", "detect",
		"--source", target, "--report-format", "json", "--report-path", "/dev/stdout", "--no-banner")
	if err != nil {
		return nil, err
	}
	return parseGitleaks(out, s.Name())
}

type gitleaksLeak struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	Secret      string `json:"Secret"`
}

// parseGitleaks maps Gitleaks' JSON array into findings. Pure, so it is tested
// with a fixture and never needs Gitleaks present. An empty report (no leaks)
// is valid and yields no findings.
func parseGitleaks(data []byte, scanner string) ([]finding.Finding, error) {
	trimmed := len(data) == 0
	if trimmed {
		return nil, nil
	}
	var leaks []gitleaksLeak
	if err := json.Unmarshal(data, &leaks); err != nil {
		return nil, err
	}
	out := make([]finding.Finding, 0, len(leaks))
	for _, l := range leaks {
		out = append(out, finding.Finding{
			Scanner:  scanner,
			RuleID:   l.RuleID,
			Severity: finding.Critical,
			Title:    l.Description,
			Location: location(l.File, l.StartLine),
			Message:  "secret detected by rule " + l.RuleID,
		})
	}
	return out, nil
}
