# cvd-hygiene-lint

Pre-submission hygiene linter for Coordinated Vulnerability Disclosure (CVD) reports, unified `.patch` diffs, and submission `.zip` bundles.

Zero external dependencies (Go standard library only).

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

Or build from source:

```bash
git clone https://github.com/walterwagner/cvd-hygiene-lint.git
cd cvd-hygiene-lint
go build -o cvd-hygiene-lint ./cmd/cvd-hygiene-lint
```

## Usage

```bash
# Lint a report directory or single file
cvd-hygiene-lint ./submission-bundle/

# Verify .patch files against a clean repository checkout
cvd-hygiene-lint -repo ./upstream-checkout ./submission-bundle/

# Emit JSON for CI integration and fail on warnings as well as errors
cvd-hygiene-lint -format json -strict ./report.md ./fix.patch ./bundle.zip
```

Exit codes:
- `0`: clean (no errors; warnings allowed unless `-strict` is set)
- `1`: hygiene findings detected
- `2`: usage or I/O error

## Development

```bash
go vet ./...
go test -race -count=1 -v ./...
```

## License

MIT — see [LICENSE](LICENSE).
