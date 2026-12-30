package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/walterwagner/cvd-hygiene-lint/internal/lint"
	"github.com/walterwagner/cvd-hygiene-lint/internal/sarif"
)

var version = "0.2.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cvd-hygiene-lint", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "text", "output format: text, json, sarif, or markdown")
	repoDir := fs.String("repo", "", "optional git repository path to verify .patch/.diff files with `git apply --check --whitespace=error`")
	maxZipMB := fs.Int64("max-zip-mb", 50, "maximum uncompressed MB of text inspected per ZIP archive")
	strict := fs.Bool("strict", false, "treat warnings as errors (non-zero exit code)")
	showVersion := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "cvd-hygiene-lint %s\n", version)
		return 0
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: cvd-hygiene-lint [flags] <file-or-dir> [...]")
		fs.PrintDefaults()
		return 2
	}

	opts := lint.Options{
		RepoDir:                 *repoDir,
		MaxZipUncompressedBytes: *maxZipMB * 1024 * 1024,
	}

	var all []lint.Finding
	for _, target := range fs.Args() {
		findings, err := lint.LintPath(target, opts)
		if err != nil {
			fmt.Fprintf(stderr, "error inspecting %s: %v\n", target, err)
			return 2
		}
		all = append(all, findings...)
	}

	switch *format {
	case "json":
		if all == nil {
			all = []lint.Finding{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(all); err != nil {
			fmt.Fprintf(stderr, "error encoding json: %v\n", err)
			return 2
		}
	case "sarif":
		if err := sarif.Write(stdout, version, all); err != nil {
			fmt.Fprintf(stderr, "error encoding sarif: %v\n", err)
			return 2
		}
	case "markdown":
		writeMarkdown(stdout, all)
	case "text":
		if len(all) == 0 {
			fmt.Fprintln(stdout, "OK: 0 hygiene issues found.")
		} else {
			for _, f := range all {
				if f.Line > 0 {
					fmt.Fprintf(stdout, "[%s] %s:%d (%s): %s\n", f.Severity, f.File, f.Line, f.Rule, f.Message)
				} else {
					fmt.Fprintf(stdout, "[%s] %s (%s): %s\n", f.Severity, f.File, f.Rule, f.Message)
				}
			}
		}
	default:
		fmt.Fprintf(stderr, "unsupported -format %q (use text, json, sarif, or markdown)\n", *format)
		return 2
	}

	for _, f := range all {
		if f.Severity == lint.SeverityError || *strict {
			return 1
		}
	}
	return 0
}

func writeMarkdown(w io.Writer, findings []lint.Finding) {
	if len(findings) == 0 {
		fmt.Fprintln(w, "### CVD Hygiene Lint")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "No hygiene issues found (0 errors, 0 warnings).")
		return
	}
	var errs, warns int
	for _, f := range findings {
		if f.Severity == lint.SeverityError {
			errs++
		} else {
			warns++
		}
	}
	fmt.Fprintf(w, "### CVD Hygiene Lint (%d errors, %d warnings)\n\n", errs, warns)
	fmt.Fprintln(w, "| Severity | Location | Rule | Message |")
	fmt.Fprintln(w, "| --- | --- | --- | --- |")
	for _, f := range findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(w, "| `%s` | `%s` | `%s` | %s |\n", f.Severity, escMD(loc), f.Rule, escMD(f.Message))
	}
}

func escMD(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
