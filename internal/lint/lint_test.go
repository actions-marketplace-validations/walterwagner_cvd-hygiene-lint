package lint

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestLintTextCleanBaseline(t *testing.T) {
	clean := `# Sample Security Report

- **CVSS v3.1:** **7.5 (High)** (` + "`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`" + `)
- **Synthetic Test Key:** AKIAEXAMPLEKEY000001
- **Documentation Placeholders:** C:\Users\..., /home/.../, /Users/.../, file:///...
- **Reproduction:** clone upstream repository and run unit tests in Docker.
`
	findings := LintTextBytes("report.md", []byte(clean))
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on clean report, got %+v", findings)
	}
}

func TestLintTextStillFlagsRealUserBeforeEllipsis(t *testing.T) {
	leaked := "Path: C:\\Users\\alice\\... and file:///C:/Users/alice/...\n"
	findings := LintTextBytes("leaked.md", []byte(leaked))
	if len(findings) != 2 {
		t.Fatalf("expected 2 leak findings when a real username precedes ellipsis, got %+v", findings)
	}
}

func TestLintTextDetectsLeaksAndCVSSMismatch(t *testing.T) {
	dirty := `# Draft Report
Path: C:\Users\alice\workspace\targets\proj\report.md
Unix: /home/alice/dev/secret.txt
URI: file:///Users/alice/report.md
Token: ghp_1234567890abcdef1234567890abcdef1234
CVSS v3.1: 9.8 (Critical) (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H)
`
	findings := LintTextBytes("dirty.md", []byte(dirty))
	wantRules := map[string]bool{
		"leak-windows-user-path": false,
		"leak-unix-home-path":    false,
		"leak-file-uri":          false,
		"secret-github-token":    false,
		"cvss-score-mismatch":    false,
	}
	for _, f := range findings {
		if _, ok := wantRules[f.Rule]; ok {
			wantRules[f.Rule] = true
		}
	}
	for rule, seen := range wantRules {
		if !seen {
			t.Errorf("expected rule %q to fire; findings=%+v", rule, findings)
		}
	}
}

func TestLintPatchChecksCRLFAndTrailingWhitespace(t *testing.T) {
	cleanPatch := "--- a/foo.go\n+++ b/foo.go\n@@ -1,2 +1,2 @@\n-old\n+new\n"
	if got := LintPatchBytes("clean.patch", []byte(cleanPatch)); len(got) != 0 {
		t.Fatalf("expected clean patch to pass, got %+v", got)
	}

	dirtyPatch := "--- a/foo.go\r\n+++ b/foo.go\r\n@@ -1,2 +1,2 @@\r\n-old\r\n+new   \r\n"
	got := LintPatchBytes("dirty.patch", []byte(dirtyPatch))
	var sawCRLF, sawWS bool
	for _, f := range got {
		if f.Rule == "patch-crlf" {
			sawCRLF = true
		}
		if f.Rule == "patch-trailing-whitespace" {
			sawWS = true
		}
	}
	if !sawCRLF || !sawWS {
		t.Fatalf("expected both patch-crlf and patch-trailing-whitespace, got %+v", got)
	}
}

func TestLintZipDetectsTraversalAndInnerLeak(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "bundle.zip")

	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)

	w1, err := zw.Create("../escape.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w1.Write([]byte("unsafe"))

	w2, err := zw.Create("report.md")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write([]byte("See C:\\Users\\dev\\private\\notes.md\n"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	findings, err := LintPath(zipPath, Options{})
	if err != nil {
		t.Fatalf("LintPath(%q) unexpected error: %v", zipPath, err)
	}
	var sawTraversal, sawInnerLeak bool
	for _, fd := range findings {
		if fd.Rule == "zip-unsafe-entry-path" {
			sawTraversal = true
		}
		if fd.Rule == "leak-windows-user-path" {
			sawInnerLeak = true
		}
	}
	if !sawTraversal || !sawInnerLeak {
		t.Fatalf("expected zip-unsafe-entry-path and leak-windows-user-path, got %+v", findings)
	}
}
