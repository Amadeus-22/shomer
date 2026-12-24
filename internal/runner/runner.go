// Package runner executes a set of scanners against one target and collects
// their findings. It runs them concurrently because they are independent, and
// it keeps going when one fails so a single broken tool never hides the rest.
package runner

import (
	"context"
	"sort"
	"sync"

	"github.com/NER-ELOHIM/shomer/internal/finding"
	"github.com/NER-ELOHIM/shomer/internal/scanner"
)

// Result is the outcome of one run: every finding, and any scanner that could
// not complete. Findings are sorted most severe first, then by scanner and
// rule, so the output is stable across runs.
type Result struct {
	Findings []finding.Finding
	Skipped  []string         // scanners whose tool was not available
	Errors   map[string]error // scanner name -> failure
}

// Run scans target with the given scanners, concurrently. An unavailable
// scanner is recorded in Skipped, not run. A scanner that errors is recorded in
// Errors; its findings (if any) are still included. The context cancels every
// scanner at once.
func Run(ctx context.Context, scanners []scanner.Scanner, target string) Result {
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		all    []finding.Finding
		result = Result{Errors: map[string]error{}}
	)

	for _, s := range scanners {
		if !s.Available() {
			result.Skipped = append(result.Skipped, s.Name())
			continue
		}
		wg.Add(1)
		go func(s scanner.Scanner) {
			defer wg.Done()
			found, err := s.Scan(ctx, target)
			mu.Lock()
			defer mu.Unlock()
			all = append(all, found...)
			if err != nil {
				result.Errors[s.Name()] = err
			}
		}(s)
	}
	wg.Wait()

	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Severity != all[j].Severity {
			return all[i].Severity > all[j].Severity // most severe first
		}
		if all[i].Scanner != all[j].Scanner {
			return all[i].Scanner < all[j].Scanner
		}
		return all[i].RuleID < all[j].RuleID
	})
	sort.Strings(result.Skipped)
	result.Findings = all
	return result
}
