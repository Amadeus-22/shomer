<h1 align="center">shomer</h1>

<p align="center">One security gate for every repository: run the scanners, normalize what they find, fail the build on your policy.</p>

<p align="center"><code>shomer</code> (Hebrew: <em>guardian, watchman</em>) runs Trivy, Gitleaks and any scanner added later behind one command, maps their output to a single shape, and exits non-zero when a finding breaches the policy — so a pipeline stops before shipping a known vulnerability or a leaked secret.</p>

## Why

Every repo needs the same checks — vulnerable dependencies, committed secrets,
insecure IaC — but each tool has its own invocation and output. shomer puts them
behind one gate so the rule for "fail the build" lives in one place and reads
the same in every repo.

## How it is built

The parts are **orthogonal** — each knows only its own job:

| Part | Knows | Does not know |
|---|---|---|
| **scanner** | its tool's output | the policy, the report |
| **policy** | severities | which tool found what |
| **report** | findings | how they were found |

Adding a scanner is **one file** implementing the `Scanner` interface and
calling `Register` — nothing else changes (open/closed). A scanner whose tool is
not installed is **skipped**, not failed, so a run degrades gracefully.

```
cmd/shomer         the CLI — wiring only
internal/finding   the one normalized Finding shape (DRY)
internal/scanner   the Scanner interface + trivy, gitleaks
internal/policy    "fail on severity N" — sees only severities
internal/runner    runs scanners concurrently, aggregates, sorts
internal/report    text table + JSON summary + SARIF (output is a separate concern)
report/            mevaser (Python): presents the JSON as a PR-comment report
```

## Run

```bash
go build ./cmd/shomer
./shomer -target . -fail-on high        # fails if any high/critical finding
./shomer -target . -fail-on none -format json
./shomer -target . -format sarif        # SARIF 2.1.0 for GitHub code scanning
```

Exit code is `1` when the policy is breached, `0` otherwise — ready for CI.

## In CI

```yaml
- uses: Amadeus-22/shomer@main
  with:
    target: .
    fail-on: high
```

To publish findings to the repository's **Security** tab, set `sarif-file`. The
policy still fails the build; the upload runs regardless, so results are visible
even on a failing run (needs `permissions: security-events: write`):

```yaml
- uses: Amadeus-22/shomer@main
  with:
    target: .
    fail-on: high
    sarif-file: shomer.sarif
```

## Roadmap (built up incrementally)

- [x] Core: Scanner interface, Trivy + Gitleaks, policy, concurrent runner, JSON/text report
- [x] SARIF output for GitHub code scanning (Security tab via the action's `sarif-file`)
- [x] mevaser (Python reporter): Markdown summary + trend, as a PR comment
- [ ] Checkov scanner (IaC)
- [ ] Container image signed with cosign (the tool practices what it preaches)

## Tests

```bash
go test ./...
```

No scanner needs to be installed: each parser is a pure function driven by a
fixture, and the runner is tested with an in-memory fake.
