package scanner

import (
	"context"
	"encoding/json"

	"github.com/Amadeus-22/shomer/internal/finding"
)

func init() { Register(&trivyScanner{}) }

// trivyScanner runs Aqua Trivy in filesystem mode and reports its vulnerability
// and misconfiguration results. It owns only the mapping from Trivy's JSON to
// the shared Finding; everything downstream is unaware Trivy was involved.
type trivyScanner struct{}

func (trivyScanner) Name() string    { return "trivy" }
func (trivyScanner) Available() bool { return toolAvailable("trivy") }

func (s trivyScanner) Scan(ctx context.Context, target string) ([]finding.Finding, error) {
	out, err := runTool(ctx, "trivy", "fs", "--quiet", "--format", "json", target)
	if err != nil {
		return nil, err
	}
	return parseTrivy(out, s.Name())
}

// trivyReport is the slice of Trivy's JSON schema shomer reads.
type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
		} `json:"Vulnerabilities"`
		Misconfigurations []struct {
			ID       string `json:"ID"`
			Title    string `json:"Title"`
			Severity string `json:"Severity"`
			Message  string `json:"Message"`
		} `json:"Misconfigurations"`
	} `json:"Results"`
}

// parseTrivy maps a Trivy JSON report into findings. It is a pure function so a
// test can feed it a fixture without Trivy installed.
func parseTrivy(data []byte, scanner string) ([]finding.Finding, error) {
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, err
	}
	var out []finding.Finding
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			out = append(out, finding.Finding{
				Scanner:  scanner,
				RuleID:   v.VulnerabilityID,
				Severity: finding.ParseSeverity(v.Severity),
				Title:    v.Title,
				Location: r.Target + ": " + v.PkgName + "@" + v.InstalledVersion,
				Message:  v.VulnerabilityID + " in " + v.PkgName,
			})
		}
		for _, m := range r.Misconfigurations {
			out = append(out, finding.Finding{
				Scanner:  scanner,
				RuleID:   m.ID,
				Severity: finding.ParseSeverity(m.Severity),
				Title:    m.Title,
				Location: r.Target,
				Message:  m.Message,
			})
		}
	}
	return out, nil
}
