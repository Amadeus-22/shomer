<h1 align="center">shomer</h1>

<p align="center"><em>One security gate for every repository — run the scanners, normalize what they find, fail the build on your policy.</em></p>

<p align="center">
  <a href="https://github.com/Amadeus-22/shomer/actions/workflows/ci.yml"><img src="https://github.com/Amadeus-22/shomer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://goreportcard.com/report/github.com/Amadeus-22/shomer"><img src="https://goreportcard.com/badge/github.com/Amadeus-22/shomer" alt="Go Report Card"></a>
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/deps-0-success" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT">
</p>

<p align="center"><code>shomer</code> (Hebrew: <em>guardian, watchman</em>) runs Trivy, Gitleaks and any scanner added later behind one command, maps their output to a single shape, and exits non-zero when a finding breaches the policy — so a pipeline stops before shipping a known vulnerability or a leaked secret.</p>

---

## The problem

Every repo needs the same checks — vulnerable dependencies, committed secrets,
insecure IaC — but each tool has its own invocation and its own output format.
The rule for *"fail the build"* ends up copied, drifting, per repo. shomer puts
the tools behind one gate so that rule lives in one place and reads the same
everywhere.

## Architecture

Findings flow one way. Each part knows only its own job, so the tools never
couple to the policy and the policy never couples to the output.

```mermaid
flowchart LR
  target([target dir]) --> runner[runner<br/>concurrent]
  subgraph scanners ["scanners · one file each, self-registered"]
    direction TB
    trivy[trivy]
    gitleaks[gitleaks]
  end
  runner --> scanners
  scanners -->|Finding| runner
  runner -->|"[]Finding"| policy[policy · fail-on N]
  runner -->|"[]Finding"| report[report]
  policy --> code([exit 0 / 1])
  report --> out([text · JSON · SARIF])
  out -. JSON .-> mevaser([mevaser.py → PR comment])
```

| Package | Knows | Does **not** know |
|---|---|---|
| `scanner` | its tool's output | the policy, the report |
| `policy` | severities | which tool found what |
| `report` | findings | how they were found |

```
cmd/shomer         the CLI — wiring only
internal/finding   the one normalized Finding (DRY)
internal/scanner   the Scanner interface + trivy, gitleaks
internal/policy    "fail on severity N" — sees only severities
internal/runner    runs scanners concurrently, aggregates, sorts
internal/report    text · JSON · SARIF (output is a separate concern)
report/            mevaser (Python): presents the JSON as a PR report
```

## Design principles

- **Orthogonal** — the table above; a change to one part doesn't touch the others.
- **Open/closed** — a new scanner is *one file* implementing `Scanner` + `Register`; nothing else changes.
- **Graceful degradation** — a scanner whose tool isn't installed is *skipped*, not failed.
- **Pure parsers** — each tool's parser is a pure function tested against a fixture; no tool needed in CI.
- **One source of truth for severity** — Go decides pass/fail; Python only presents.
- **Zero dependencies** — standard library only.

## Run

```bash
go build ./cmd/shomer
./shomer -target . -fail-on high        # fails on any high/critical finding
./shomer -target . -format json         # machine-readable summary
./shomer -target . -format sarif        # SARIF 2.1.0 for GitHub code scanning
```

Exit code is `1` when the policy is breached, `0` otherwise.

## In CI

```yaml
- uses: Amadeus-22/shomer@main
  with:
    target: .
    fail-on: high
```

Publish findings to the repository's **Security** tab with `sarif-file` (needs
`permissions: security-events: write`); the upload runs even on a failing gate:

```yaml
- uses: Amadeus-22/shomer@main
  with: { target: ., fail-on: high, sarif-file: shomer.sarif }
```

## Part of a suite

shomer is one layer. [galah](https://github.com/Amadeus-22/galah) reveals the
external surface; [mishmar](https://github.com/Amadeus-22/mishmar) orchestrates
the whole suite under one gate.

## Roadmap

- [x] Core — Scanner interface, Trivy + Gitleaks, concurrent runner, text/JSON report
- [x] SARIF output + `mevaser` Python PR reporter
- [ ] Checkov (IaC) and Grype scanners
- [ ] Container image signed with cosign

## Tests

```bash
go test ./...                              # Go core
python3 -m unittest discover -s report     # mevaser
```
