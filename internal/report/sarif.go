package report

// SARIF output lets GitHub Code Scanning ingest shomer's findings: upload the
// file with github/codeql-action/upload-sarif and each finding shows up in the
// repository's Security tab, annotated on the offending line. It is just
// another format function, so scanning and policy never learn it exists.
//
// The shape follows SARIF 2.1.0. GitHub reads two things per result: `level`
// (error/warning/note) for the icon, and a `security-severity` property on the
// rule (a CVSS-like 0-10 string) for the severity column. We derive both from
// our own Severity so the mapping lives in exactly one place.

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/NER-ELOHIM/shomer/internal/finding"
)

// toolVersion is reported as the SARIF driver version. Bump it with releases.
const toolVersion = "0.1.0"

const informationURI = "https://github.com/NER-ELOHIM/shomer"

// sarifLog is the top-level SARIF document.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	// SecuritySeverity is the string GitHub reads to place a result in its
	// critical/high/medium/low column, independent of `level`.
	SecuritySeverity string `json:"security-severity"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// sarifLevel maps our severity to the three levels GitHub renders. Unknown
// becomes "none" so an unclassified finding is recorded without a false alarm.
func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.Critical, finding.High:
		return "error"
	case finding.Medium:
		return "warning"
	case finding.Low:
		return "note"
	default:
		return "none"
	}
}

// securitySeverity maps our severity to the CVSS-like score GitHub buckets on.
// The numbers sit in the middle of each GitHub band (>=9 critical, >=7 high,
// >=4 medium, >0 low) so rounding never pushes a finding into the wrong column.
func securitySeverity(s finding.Severity) string {
	switch s {
	case finding.Critical:
		return "9.8"
	case finding.High:
		return "8.1"
	case finding.Medium:
		return "5.5"
	case finding.Low:
		return "2.0"
	default:
		return "0.0"
	}
}

// splitLocation turns a Finding.Location ("file.go:42", "go.mod", or "") into a
// SARIF artifact URI and an optional line. Only a trailing ":<digits>" is read
// as a line; anything else is part of the path, so a bare "go.mod" keeps no
// region and an empty location yields no location at all.
func splitLocation(loc string) (uri string, line int, ok bool) {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return "", 0, false
	}
	if i := strings.LastIndex(loc, ":"); i > 0 && i < len(loc)-1 {
		if n, err := strconv.Atoi(loc[i+1:]); err == nil && n > 0 {
			return loc[:i], n, true
		}
	}
	return loc, 0, true
}

// SARIF writes the summary as a SARIF 2.1.0 log. Rules are de-duplicated by
// rule ID (a scanner that reports the same CVE on ten packages contributes one
// rule and ten results), and each rule carries the highest severity seen for
// it so its Security-tab score is not understated.
func SARIF(w io.Writer, s Summary) error {
	ruleIndex := map[string]int{}
	ruleMaxSev := map[string]finding.Severity{}
	var rules []sarifRule
	var results []sarifResult

	for _, f := range s.Findings {
		id := f.RuleID
		if id == "" {
			id = f.Scanner
		}

		idx, seen := ruleIndex[id]
		if !seen {
			idx = len(rules)
			ruleIndex[id] = idx
			rules = append(rules, sarifRule{
				ID:               id,
				Name:             f.Title,
				ShortDescription: sarifText{Text: f.Title},
				Properties:       sarifRuleProps{SecuritySeverity: securitySeverity(f.Severity)},
			})
		}
		if f.Severity > ruleMaxSev[id] {
			ruleMaxSev[id] = f.Severity
			rules[idx].Properties.SecuritySeverity = securitySeverity(f.Severity)
		}

		msg := f.Message
		if msg == "" {
			msg = f.Title
		}
		r := sarifResult{
			RuleID:    id,
			RuleIndex: idx,
			Level:     sarifLevel(f.Severity),
			Message:   sarifText{Text: msg},
		}
		if uri, line, ok := splitLocation(f.Location); ok {
			phys := sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}
			if line > 0 {
				phys.Region = &sarifRegion{StartLine: line}
			}
			r.Locations = []sarifLocation{{PhysicalLocation: phys}}
		}
		results = append(results, r)
	}

	if rules == nil {
		rules = []sarifRule{}
	}
	if results == nil {
		results = []sarifResult{}
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "shomer",
				InformationURI: informationURI,
				Version:        toolVersion,
				Rules:          rules,
			}},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
