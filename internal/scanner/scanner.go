// Package scanner defines what a scanner is and nothing about any particular
// one. A scanner wraps an external tool (Trivy, Gitleaks, ...) and turns its
// output into []finding.Finding. Adding a scanner means adding a file that
// implements Scanner and calls Register in its init; no other package changes.
package scanner

import (
	"context"
	"sort"
	"sync"

	"github.com/NER-ELOHIM/shomer/internal/finding"
)

// Scanner is one security tool behind a common surface.
type Scanner interface {
	// Name is the stable identifier used in output and on the command line.
	Name() string
	// Available reports whether the underlying tool can run here. The runner
	// skips an unavailable scanner instead of failing the whole run, so a
	// machine without Gitleaks still gets the Trivy results.
	Available() bool
	// Scan inspects target (a path or URL) and returns normalized findings.
	Scan(ctx context.Context, target string) ([]finding.Finding, error)
}

var (
	mu       sync.RWMutex
	registry = map[string]Scanner{}
)

// Register adds a scanner to the registry. It panics on a duplicate name,
// because that is a programming error caught at startup, not a runtime
// condition to recover from.
func Register(s Scanner) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[s.Name()]; dup {
		panic("scanner already registered: " + s.Name())
	}
	registry[s.Name()] = s
}

// All returns every registered scanner, ordered by name so a run is
// deterministic.
func All() []Scanner {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Scanner, 0, len(registry))
	for _, s := range registry {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Get returns the named scanner, or nil when it is not registered.
func Get(name string) Scanner {
	mu.RLock()
	defer mu.RUnlock()
	return registry[name]
}
