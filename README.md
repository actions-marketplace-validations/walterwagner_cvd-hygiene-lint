# cvd-hygiene-lint

[![CI](https://github.com/walterwagner/cvd-hygiene-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/walterwagner/cvd-hygiene-lint/actions/workflows/ci.yml)
[![CodeQL](https://github.com/walterwagner/cvd-hygiene-lint/actions/workflows/codeql.yml/badge.svg)](https://github.com/walterwagner/cvd-hygiene-lint/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/walterwagner/cvd-hygiene-lint)](https://github.com/walterwagner/cvd-hygiene-lint/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/walterwagner/cvd-hygiene-lint)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Pre-submission hygiene linter for Coordinated Vulnerability Disclosure (CVD) reports, unified `.patch` diffs, and submission `.zip` bundles.

Zero external dependencies (Go standard library only), with **text**, **JSON**, **Markdown**, and **SARIF v2.1.0** outputs plus a reusable GitHub Action.

## What It Checks

- **Workspace and identity leak prevention:** flags local Windows paths (`C:\Users\...`), Unix home paths (`/Users/...`, `/home/...`), and `file:///` URIs before a report or archive leaves your workstation.
- **Accidental credential detection:** flags AWS access keys (`AKIA`/`ASIA`, allowing clearly synthetic `EXAMPLE`/`PLACEHOLDER` tokens), GitHub tokens (`ghp_`/`gho_`/`github_pat_`), Slack tokens, and PEM private key headers.
- **CVSS v3.1 verification:** parses every `CVSS:3.1/...` vector using the FIRST.org Appendix A integer `Roundup` specification, rejects malformed metrics, and catches numeric score claims on the same line that disagree with the vector.
- **Unified diff hygiene:** flags CRLF (`\r\n`) line endings, trailing whitespace on added lines, and missing diff headers; optionally validates patches against a target checkout via `git apply --check --whitespace=error`.
- **ZIP archive safety:** verifies archive entries contain no path traversal (`..`, absolute paths, or drive prefixes), enforces an uncompressed inspection cap, and runs text/patch checks on entries inside the bundle.

## Installation

```bash
go install github.com/walterwagner/cvd-hygiene-lint/cmd/cvd-hygiene-lint@latest
```

Pre-built binaries with SHA-256 checksums are published on the [Releases](https://github.com/walterwagner/cvd-hygiene-lint/releases) page, or build from source:

```bash
git clone https://github.com/walterwagner/cvd-hygiene-lint.git
cd cvd-hygiene-lint
go build -o cvd-hygiene-lint ./cmd/cvd-hygiene-lint
./cvd-hygiene-lint testdata/clean-report.md
```

## Usage

```bash
# Lint a report directory or single file
cvd-hygiene-lint ./submission-bundle/

# Verify .patch files against a clean repository checkout
cvd-hygiene-lint -repo ./upstream-checkout ./submission-bundle/

# Emit Markdown summary table for GitHub Step Summary or PR comments
cvd-hygiene-lint -format markdown ./submission-bundle/ >> "$GITHUB_STEP_SUMMARY"

# Emit SARIF v2.1.0 for GitHub Code Scanning and fail on warnings
cvd-hygiene-lint -format sarif -strict ./report.md ./fix.patch ./bundle.zip > results.sarif
```

Exit codes:
- `0`: clean (no errors; warnings allowed unless `-strict` is set)
- `1`: hygiene findings detected
- `2`: usage or I/O error

## GitHub Actions

```yaml
- uses: walterwagner/cvd-hygiene-lint@v0.2.0
  with:
    path: ./advisories
    format: sarif
    strict: "true"
    sarif-file: cvd-hygiene.sarif
```

## Development

```bash
go vet ./...
go test -race -count=1 -v ./...
```

## License

MIT — see [LICENSE](LICENSE).
