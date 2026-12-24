package finding

import (
	"encoding/json"
	"testing"
)

func TestSeverityJSONRoundTrip(t *testing.T) {
	b, err := json.Marshal(High)
	if err != nil || string(b) != `"high"` {
		t.Fatalf("Marshal(High) = %s, %v; want \"high\"", b, err)
	}
	var s Severity
	if err := json.Unmarshal([]byte(`"critical"`), &s); err != nil || s != Critical {
		t.Fatalf("Unmarshal = %v, %v; want Critical", s, err)
	}
}

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{
		"critical": Critical, "CRITICAL": Critical, "High": High,
		"medium": Medium, "low": Low, "": Unknown, "bogus": Unknown,
	}
	for in, want := range cases {
		if got := ParseSeverity(in); got != want {
			t.Errorf("ParseSeverity(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestSeverityAtLeast(t *testing.T) {
	if !Critical.AtLeast(High) {
		t.Error("Critical should be at least High")
	}
	if High.AtLeast(Critical) {
		t.Error("High should not be at least Critical")
	}
	if !Medium.AtLeast(Medium) {
		t.Error("Medium should be at least Medium")
	}
	if Unknown.AtLeast(Low) {
		t.Error("Unknown should not be at least Low")
	}
}

func TestSeverityString(t *testing.T) {
	if Critical.String() != "critical" {
		t.Errorf("got %q", Critical.String())
	}
	if Severity(99).String() != "unknown" {
		t.Errorf("out-of-range severity should be unknown, got %q", Severity(99).String())
	}
}
