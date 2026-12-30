package lint

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/walterwagner/cvd-hygiene-lint/internal/cvss"
)

// Severity describes the importance of a lint finding.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Finding represents a single hygiene issue discovered in a submission artifact.
type Finding struct {
	File     string   `json:"file"`
	Line     int      `json:"line,omitempty"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Options configures linter behavior.
type Options struct {
	// RepoDir, if non-empty, runs `git apply --check --whitespace=error` on .patch/.diff files.
	RepoDir string
	// MaxZipUncompressedBytes limits total uncompressed bytes inspected inside a ZIP archive.
	MaxZipUncompressedBytes int64
}

const DefaultMaxZipUncompressedBytes int64 = 50 * 1024 * 1024

var (
	winUserPathRe  = regexp.MustCompile(`(?i)\b[a-z]:\\(?:users|documents and settings)\\([^\s"'` + "`" + `<>|]+)`)
	unixHomePathRe = regexp.MustCompile(`(?:^|[\s("'` + "`" + `])(?:/Users/|/home/)([A-Za-z0-9._-]+)/`)
	fileURIRe      = regexp.MustCompile(`(?i)\bfile:///([^\s"'` + "`" + `<>)]+)`)

	secretRules = []struct {
		rule string
		re   *regexp.Regexp
		msg  string
	}{
		{
			rule: "secret-aws-key",
			re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			msg:  "possible AWS access key ID detected (use clearly synthetic EXAMPLE/PLACEHOLDER tokens or redact)",
		},
		{
			rule: "secret-github-token",
			re:   regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b`),
			msg:  "possible GitHub personal access or OAuth token detected",
		},
		{
			rule: "secret-private-key",
			re:   regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
			msg:  "private key header detected in report artifact",
		},
		{
			rule: "secret-slack-token",
			re:   regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`),
			msg:  "possible Slack token detected",
		},
	}

	syntheticAllowRe = regexp.MustCompile(`(?i)(?:EXAMPLE|SYNTHETIC|DUMMY|FAKE|PLACEHOLDER|TESTKEY|0000000000)`)
)

// LintPath inspects a single file or recursively walks a directory.
func LintPath(target string, opts Options) ([]Finding, error) {
	if opts.MaxZipUncompressedBytes <= 0 {
		opts.MaxZipUncompressedBytes = DefaultMaxZipUncompressedBytes
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return lintFile(target, target, opts)
	}

	var all []Finding
	err = filepath.WalkDir(target, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(target, p)
		findings, lerr := lintFile(p, filepath.ToSlash(rel), opts)
		if lerr != nil {
			return lerr
		}
		all = append(all, findings...)
		return nil
	})
	return all, err
}

func lintFile(absPath, displayPath string, opts Options) ([]Finding, error) {
	ext := strings.ToLower(filepath.Ext(absPath))
	switch ext {
	case ".zip":
		return lintZipFile(absPath, displayPath, opts)
	case ".patch", ".diff":
		data, err := os.ReadFile(absPath)
		if err != nil {
			return nil, err
		}
		findings := LintPatchBytes(displayPath, data)
		if opts.RepoDir != "" {
			findings = append(findings, checkGitApply(absPath, displayPath, opts.RepoDir)...)
		}
		return findings, nil
	case ".md", ".markdown", ".txt", ".json", ".yaml", ".yml":
		data, err := os.ReadFile(absPath)
		if err != nil {
			return nil, err
		}
		return LintTextBytes(displayPath, data), nil
	default:
		return nil, nil
	}
}

// LintTextBytes runs local-path, credential, and CVSS v3.1 consistency checks on text content.
func LintTextBytes(displayPath string, data []byte) []Finding {
	text := string(data)
	lines := strings.Split(text, "\n")
	var findings []Finding

	for i, line := range lines {
		lineNo := i + 1
		if m := winUserPathRe.FindStringSubmatch(line); len(m) == 2 && !isPlaceholderSegment(m[1]) {
			findings = append(findings, Finding{
				File:     displayPath,
				Line:     lineNo,
				Rule:     "leak-windows-user-path",
				Severity: SeverityError,
				Message:  fmt.Sprintf("local Windows user path leaked: %q", m[0]),
			})
		}
		if m := unixHomePathRe.FindStringSubmatch(line); len(m) == 2 && !isPlaceholderSegment(m[1]) {
			findings = append(findings, Finding{
				File:     displayPath,
				Line:     lineNo,
				Rule:     "leak-unix-home-path",
				Severity: SeverityError,
				Message:  fmt.Sprintf("local Unix home path leaked: %q", strings.TrimSpace(m[0])),
			})
		}
		if m := fileURIRe.FindStringSubmatch(line); len(m) == 2 && !isPlaceholderSegment(m[1]) {
			findings = append(findings, Finding{
				File:     displayPath,
				Line:     lineNo,
				Rule:     "leak-file-uri",
				Severity: SeverityError,
				Message:  fmt.Sprintf("local file:// URI leaked: %q", m[0]),
			})
		}
		for _, sr := range secretRules {
			if m := sr.re.FindString(line); m != "" {
				if sr.rule == "secret-aws-key" && syntheticAllowRe.MatchString(m) {
					continue
				}
				findings = append(findings, Finding{
					File:     displayPath,
					Line:     lineNo,
					Rule:     sr.rule,
					Severity: SeverityError,
					Message:  sr.msg,
				})
			}
		}
	}

	for _, cm := range cvss.ExtractFromText(text) {
		parsed, err := cvss.Parse(cm.Vector)
		if err != nil {
			findings = append(findings, Finding{
				File:     displayPath,
				Line:     cm.Line,
				Rule:     "cvss-invalid-vector",
				Severity: SeverityError,
				Message:  fmt.Sprintf("invalid CVSS v3.1 vector %q: %v", cm.Vector, err),
			})
			continue
		}
		score, _ := parsed.BaseScore()
		if cm.ClaimedScore != nil && math.Abs(*cm.ClaimedScore-score) > 0.05 {
			findings = append(findings, Finding{
				File:     displayPath,
				Line:     cm.Line,
				Rule:     "cvss-score-mismatch",
				Severity: SeverityError,
				Message:  fmt.Sprintf("claimed score %.1f does not match CVSS v3.1 vector %s (calculated %.1f %s)", *cm.ClaimedScore, cm.Vector, score, cvss.Severity(score)),
			})
		}
	}

	return findings
}

// LintPatchBytes checks unified diff formatting, LF line endings, trailing whitespace, and text hygiene.
func LintPatchBytes(displayPath string, data []byte) []Finding {
	var findings []Finding
	if bytes.Contains(data, []byte("\r\n")) {
		findings = append(findings, Finding{
			File:     displayPath,
			Rule:     "patch-crlf",
			Severity: SeverityError,
			Message:  "patch contains CRLF (\\r\\n) line endings; convert to pure LF before submission",
		})
	}

	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	hasOldHeader := false
	hasNewHeader := false
	hasHunk := false

	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "--- "):
			hasOldHeader = true
		case strings.HasPrefix(line, "+++ "):
			hasNewHeader = true
		case strings.HasPrefix(line, "@@ "):
			hasHunk = true
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++ ") {
			added := line[1:]
			if len(added) > 0 && (strings.HasSuffix(added, " ") || strings.HasSuffix(added, "\t")) {
				findings = append(findings, Finding{
					File:     displayPath,
					Line:     i + 1,
					Rule:     "patch-trailing-whitespace",
					Severity: SeverityWarning,
					Message:  "added line has trailing whitespace (fails `git apply --whitespace=error`)",
				})
			}
		}
	}

	if !hasOldHeader || !hasNewHeader || !hasHunk {
		findings = append(findings, Finding{
			File:     displayPath,
			Rule:     "patch-invalid-diff",
			Severity: SeverityError,
			Message:  "file is missing standard unified diff headers (--- / +++ / @@)",
		})
	}

	findings = append(findings, LintTextBytes(displayPath, data)...)
	return findings
}

func checkGitApply(absPatchPath, displayPath, repoDir string) []Finding {
	cmd := exec.Command("git", "-C", repoDir, "apply", "--check", "--whitespace=error", absPatchPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return []Finding{{
			File:     displayPath,
			Rule:     "patch-git-apply-failed",
			Severity: SeverityError,
			Message:  fmt.Sprintf("git apply --check --whitespace=error failed: %s", strings.TrimSpace(string(out))),
		}}
	}
	return nil
}

func lintZipFile(absPath, displayPath string, opts Options) ([]Finding, error) {
	zr, err := zip.OpenReader(absPath)
	if err != nil {
		return []Finding{{
			File:     displayPath,
			Rule:     "zip-corrupt",
			Severity: SeverityError,
			Message:  fmt.Sprintf("unable to open zip archive: %v", err),
		}}, nil
	}
	defer zr.Close()

	var findings []Finding
	var totalRead int64

	for _, f := range zr.File {
		entryName := f.Name
		normalized := strings.ReplaceAll(entryName, "\\", "/")
		if strings.HasPrefix(normalized, "/") || strings.Contains(normalized, ":") || isTraversal(normalized) {
			findings = append(findings, Finding{
				File:     displayPath + "!" + entryName,
				Rule:     "zip-unsafe-entry-path",
				Severity: SeverityError,
				Message:  fmt.Sprintf("archive entry %q uses an absolute or traversal path", entryName),
			})
			continue
		}
		if f.FileInfo().IsDir() {
			continue
		}

		ext := strings.ToLower(path.Ext(normalized))
		if ext != ".md" && ext != ".markdown" && ext != ".txt" && ext != ".patch" && ext != ".diff" && ext != ".json" && ext != ".yaml" && ext != ".yml" {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			findings = append(findings, Finding{
				File:     displayPath + "!" + entryName,
				Rule:     "zip-unreadable-entry",
				Severity: SeverityError,
				Message:  fmt.Sprintf("failed reading archive entry: %v", err),
			})
			continue
		}

		remaining := opts.MaxZipUncompressedBytes - totalRead
		if remaining <= 0 {
			rc.Close()
			findings = append(findings, Finding{
				File:     displayPath,
				Rule:     "zip-size-limit",
				Severity: SeverityError,
				Message:  fmt.Sprintf("uncompressed text inside zip exceeded %d bytes", opts.MaxZipUncompressedBytes),
			})
			break
		}

		data, err := io.ReadAll(io.LimitReader(rc, remaining+1))
		rc.Close()
		if err != nil {
			return nil, err
		}
		totalRead += int64(len(data))
		if totalRead > opts.MaxZipUncompressedBytes {
			findings = append(findings, Finding{
				File:     displayPath,
				Rule:     "zip-size-limit",
				Severity: SeverityError,
				Message:  fmt.Sprintf("uncompressed text inside zip exceeded %d bytes", opts.MaxZipUncompressedBytes),
			})
			break
		}

		innerPath := displayPath + "!" + normalized
		if ext == ".patch" || ext == ".diff" {
			findings = append(findings, LintPatchBytes(innerPath, data)...)
		} else {
			findings = append(findings, LintTextBytes(innerPath, data)...)
		}
	}

	return findings, nil
}

func isTraversal(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isPlaceholderSegment(rest string) bool {
	trimmed := strings.TrimRight(rest, `\/),;:`)
	return trimmed == "..." || strings.HasPrefix(trimmed, ".../") || strings.HasPrefix(trimmed, `...\`)
}
