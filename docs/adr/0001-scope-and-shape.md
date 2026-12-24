# 0001 — Scope and shape

## Context
Every repository needs the same security checks in CI: known-vulnerable
dependencies, committed secrets, insecure infrastructure-as-code. Running each
tool by hand, with a different invocation and output per repo, does not scale.

## Decision
shomer is one binary that runs a set of scanners against a target, normalizes
their output into a single `Finding`, applies one policy ("fail on severity N"),
and reports. The parts are orthogonal:

- a **scanner** wraps one tool and maps its output to `Finding`; it knows
  nothing about policy or output;
- the **policy** sees only severities; it knows nothing about which tool found
  what;
- the **report** sees only findings; it knows nothing about how they were found.

Adding a scanner is one file implementing `Scanner` and calling `Register`. No
other package changes. A scanner whose tool is absent is skipped, so a run
degrades instead of failing.

## Consequences
- The Go side decides pass/fail; the Python reporter only presents. Severity
  logic lives once (DRY).
- SARIF output, image signing (cosign) and the PR-comment reporter are later
  increments; the shape above does not change to accommodate them.
