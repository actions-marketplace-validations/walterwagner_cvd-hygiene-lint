package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunVersionAndUsageErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"-version"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for -version, got %d", code)
	}
	if !strings.Contains(out.String(), "cvd-hygiene-lint ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when no arguments passed, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "xml", "README.md"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for unsupported format, got %d", code)
	}
}

func TestRunFormatsAndStrictMode(t *testing.T) {
	dir := t.TempDir()
	cleanPath := filepath.Join(dir, "clean.md")
	if err := os.WriteFile(cleanPath, []byte("# Clean\nCVSS v3.1: 7.5 (High) (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{cleanPath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for clean report, got %d (stderr=%s)", code, errBuf.String())
	}

	warnPatch := filepath.Join(dir, "warn.patch")
	if err := os.WriteFile(warnPatch, []byte("--- a/x.go\n+++ b/x.go\n@@ -1 +1 @@\n-old\n+new \n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "json", warnPatch}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for warning-only patch without -strict, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "sarif", "-strict", warnPatch}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for warning-only patch with -strict, got %d", code)
	}

	var sarifDoc map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarifDoc); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, out.String())
	}
	if sarifDoc["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarifDoc["version"])
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "markdown", cleanPath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for clean markdown report, got %d", code)
	}
	if !strings.Contains(out.String(), "No hygiene issues found") {
		t.Fatalf("unexpected clean markdown output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "markdown", "-strict", warnPatch}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for markdown warning with -strict, got %d", code)
	}
	if !strings.Contains(out.String(), "| `warning` |") || !strings.Contains(out.String(), "patch-trailing-whitespace") {
		t.Fatalf("unexpected markdown table output: %q", out.String())
	}
}
