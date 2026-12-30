package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/walterwagner/cvd-hygiene-lint/internal/lint"
)

const version = "0.1.0"

func main() {
	format := flag.String("format", "text", "output format: text or json")
	repoDir := flag.String("repo", "", "optional git repository path to verify .patch/.diff files with `git apply --check --whitespace=error`")
	maxZipMB := flag.Int64("max-zip-mb", 50, "maximum uncompressed MB of text inspected per ZIP archive")
	strict := flag.Bool("strict", false, "treat warnings as errors (non-zero exit code)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("cvd-hygiene-lint %s\n", version)
		return
	}
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: cvd-hygiene-lint [flags] <file-or-dir> [...]")
		flag.PrintDefaults()
		os.Exit(2)
	}

	opts := lint.Options{
		RepoDir:                 *repoDir,
		MaxZipUncompressedBytes: *maxZipMB * 1024 * 1024,
	}

	var all []lint.Finding
	for _, target := range flag.Args() {
		findings, err := lint.LintPath(target, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error inspecting %s: %v\n", target, err)
			os.Exit(2)
		}
		all = append(all, findings...)
	}

	switch *format {
	case "json":
		if all == nil {
			all = []lint.Finding{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(all)
	case "text":
		if len(all) == 0 {
			fmt.Println("OK: 0 hygiene issues found.")
		} else {
			for _, f := range all {
				if f.Line > 0 {
					fmt.Printf("[%s] %s:%d (%s): %s\n", f.Severity, f.File, f.Line, f.Rule, f.Message)
				} else {
					fmt.Printf("[%s] %s (%s): %s\n", f.Severity, f.File, f.Rule, f.Message)
				}
			}
		}
	default:
		fmt.Fprintf(os.Stderr, "unsupported -format %q (use text or json)\n", *format)
		os.Exit(2)
	}

	for _, f := range all {
		if f.Severity == lint.SeverityError || *strict {
			os.Exit(1)
		}
	}
}
