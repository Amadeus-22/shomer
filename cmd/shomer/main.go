// Command shomer runs the registered security scanners against a target, prints
// the findings, and exits non-zero when the policy is breached so a CI job
// fails. It wires the packages together and owns no scanning logic of its own.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/Amadeus-22/shomer/internal/finding"
	"github.com/Amadeus-22/shomer/internal/policy"
	"github.com/Amadeus-22/shomer/internal/report"
	"github.com/Amadeus-22/shomer/internal/runner"
	"github.com/Amadeus-22/shomer/internal/scanner"
)

func main() {
	target := flag.String("target", ".", "path to scan")
	failOn := flag.String("fail-on", "high", "lowest severity that fails the build: low|medium|high|critical, or none")
	format := flag.String("format", "text", "output format: text|json|sarif")
	flag.Parse()

	gate := policy.Policy{FailOn: finding.ParseSeverity(*failOn)}
	if *failOn == "none" {
		gate.FailOn = finding.Unknown
	}

	res := runner.Run(context.Background(), scanner.All(), *target)
	breaches := gate.Breaches(res.Findings)
	summary := report.Build(*target, res, breaches)

	switch *format {
	case "json":
		if err := report.JSON(os.Stdout, summary); err != nil {
			fmt.Fprintln(os.Stderr, "shomer:", err)
			os.Exit(2)
		}
	case "sarif":
		if err := report.SARIF(os.Stdout, summary); err != nil {
			fmt.Fprintln(os.Stderr, "shomer:", err)
			os.Exit(2)
		}
	default:
		report.Text(os.Stdout, summary)
	}

	if summary.Failed {
		os.Exit(1)
	}
}
