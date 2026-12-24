package scanner

import (
	"testing"

	"github.com/NER-ELOHIM/shomer/internal/finding"
)

const trivyFixture = `{
  "Results": [
    {
      "Target": "go.mod",
      "Vulnerabilities": [
        {"VulnerabilityID":"CVE-2021-0001","PkgName":"foo","InstalledVersion":"1.2.3","Severity":"CRITICAL","Title":"bad bug"}
      ]
    },
    {
      "Target": "Dockerfile",
      "Misconfigurations": [
        {"ID":"DS002","Title":"root user","Severity":"HIGH","Message":"image runs as root"}
      ]
    }
  ]
}`

func TestParseTrivy(t *testing.T) {
	got, err := parseTrivy([]byte(trivyFixture), "trivy")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 findings, got %d", len(got))
	}
	if got[0].Severity != finding.Critical || got[0].RuleID != "CVE-2021-0001" {
		t.Errorf("vulnerability mapped wrong: %+v", got[0])
	}
	if got[1].Severity != finding.High || got[1].RuleID != "DS002" {
		t.Errorf("misconfiguration mapped wrong: %+v", got[1])
	}
}

const gitleaksFixture = `[
  {"RuleID":"aws-access-key","Description":"AWS Access Key","File":"config.yml","StartLine":12,"Secret":"AKIA..."}
]`

func TestParseGitleaks(t *testing.T) {
	got, err := parseGitleaks([]byte(gitleaksFixture), "gitleaks")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d", len(got))
	}
	if got[0].Severity != finding.Critical {
		t.Errorf("a leaked secret must be Critical, got %v", got[0].Severity)
	}
	if got[0].Location != "config.yml:12" {
		t.Errorf("location = %q, want config.yml:12", got[0].Location)
	}
}

func TestParseGitleaksEmpty(t *testing.T) {
	got, err := parseGitleaks(nil, "gitleaks")
	if err != nil || got != nil {
		t.Errorf("empty report should yield no findings and no error, got %v / %v", got, err)
	}
}

func TestRegistryHasRealScanners(t *testing.T) {
	// The real scanners register themselves in init; the binary ships with them.
	for _, name := range []string{"trivy", "gitleaks"} {
		if Get(name) == nil {
			t.Errorf("scanner %q not registered", name)
		}
	}
}
