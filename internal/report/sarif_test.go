package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Amadeus-22/shomer/internal/finding"
)

// decodeSARIF runs SARIF and unmarshals it back, failing on invalid JSON.
func decodeSARIF(t *testing.T, s Summary) sarifLog {
	t.Helper()
	var buf bytes.Buffer
	if err := SARIF(&buf, s); err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	return log
}

func TestSARIFEnvelope(t *testing.T) {
	log := decodeSARIF(t, Summary{Target: "."})
	if log.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	if log.Runs[0].Tool.Driver.Name != "shomer" {
		t.Errorf("driver name = %q, want shomer", log.Runs[0].Tool.Driver.Name)
	}
	// Empty run must still serialize rules/results as [] (not null) so strict
	// SARIF consumers accept it.
	if log.Runs[0].Results == nil {
		t.Error("results should be [], got null")
	}
}

func TestSARIFDedupAndMaxSeverity(t *testing.T) {
	// Same rule id on two findings, the second more severe: one rule, two
	// results, and the rule's score reflects the higher severity.
	log := decodeSARIF(t, Summary{Findings: []finding.Finding{
		{Scanner: "trivy", RuleID: "CVE-1", Severity: finding.Low, Title: "cve one"},
		{Scanner: "trivy", RuleID: "CVE-1", Severity: finding.Critical, Title: "cve one"},
	}})
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != 1 {
		t.Fatalf("rules = %d, want 1 (deduped)", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(run.Results))
	}
	if got := run.Tool.Driver.Rules[0].Properties.SecuritySeverity; got != "9.8" {
		t.Errorf("rule security-severity = %q, want 9.8 (max seen)", got)
	}
	for _, r := range run.Results {
		if r.RuleIndex != 0 {
			t.Errorf("ruleIndex = %d, want 0", r.RuleIndex)
		}
	}
}

func TestSARIFLevelMapping(t *testing.T) {
	cases := map[finding.Severity]string{
		finding.Critical: "error",
		finding.High:     "error",
		finding.Medium:   "warning",
		finding.Low:      "note",
		finding.Unknown:  "none",
	}
	for sev, want := range cases {
		log := decodeSARIF(t, Summary{Findings: []finding.Finding{
			{Scanner: "s", RuleID: "r", Severity: sev, Title: "t"},
		}})
		if got := log.Runs[0].Results[0].Level; got != want {
			t.Errorf("severity %v -> level %q, want %q", sev, got, want)
		}
	}
}

func TestSARIFLocationParsing(t *testing.T) {
	log := decodeSARIF(t, Summary{Findings: []finding.Finding{
		{Scanner: "gitleaks", RuleID: "secret", Severity: finding.High, Title: "a", Location: "config.yml:42"},
		{Scanner: "trivy", RuleID: "cve", Severity: finding.High, Title: "b", Location: "go.mod"},
		{Scanner: "x", RuleID: "y", Severity: finding.High, Title: "c", Location: ""},
	}})
	res := log.Runs[0].Results

	// "file:line" -> uri + region.
	loc := res[0].Locations
	if len(loc) != 1 || loc[0].PhysicalLocation.ArtifactLocation.URI != "config.yml" {
		t.Fatalf("uri not parsed: %+v", loc)
	}
	if loc[0].PhysicalLocation.Region == nil || loc[0].PhysicalLocation.Region.StartLine != 42 {
		t.Errorf("line not parsed: %+v", loc[0].PhysicalLocation.Region)
	}

	// bare file -> uri, no region.
	loc = res[1].Locations
	if len(loc) != 1 || loc[0].PhysicalLocation.ArtifactLocation.URI != "go.mod" {
		t.Fatalf("bare uri wrong: %+v", loc)
	}
	if loc[0].PhysicalLocation.Region != nil {
		t.Errorf("bare file should have no region, got %+v", loc[0].PhysicalLocation.Region)
	}

	// empty location -> no locations at all.
	if res[2].Locations != nil {
		t.Errorf("empty location should yield no locations, got %+v", res[2].Locations)
	}
}

func TestSARIFEmptyRuleIDFallsBackToScanner(t *testing.T) {
	log := decodeSARIF(t, Summary{Findings: []finding.Finding{
		{Scanner: "gitleaks", RuleID: "", Severity: finding.High, Title: "leaked key"},
	}})
	if got := log.Runs[0].Results[0].RuleID; got != "gitleaks" {
		t.Errorf("empty rule id should fall back to scanner, got %q", got)
	}
}
