package sarif

import (
	"encoding/json"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/walterwagner/cvd-hygiene-lint/internal/lint"
)

const schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

// Log represents a minimal SARIF v2.1.0 log document suitable for GitHub Code Scanning.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run represents a single static analysis tool execution.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

// Tool describes the analyzer producing the SARIF run.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver describes the core binary and its rules.
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Rule describes a single diagnostic rule identifier.
type Rule struct {
	ID               string  `json:"id"`
	ShortDescription Message `json:"shortDescription"`
}

// Result describes one emitted finding.
type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations,omitempty"`
}

// Message holds diagnostic text.
type Message struct {
	Text string `json:"text"`
}

// Location maps a result to a file and optional line number.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation identifies an artifact URI and optional region.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation holds a normalized slash-separated URI.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// Region identifies a 1-based source line.
type Region struct {
	StartLine int `json:"startLine"`
}

var ruleDescriptions = map[string]string{
	"leak-windows-user-path":    "Local Windows user directory path leaked in report artifact",
	"leak-unix-home-path":       "Local Unix home directory path leaked in report artifact",
	"leak-file-uri":             "Local file:// URI leaked in report artifact",
	"secret-aws-key":            "Potential AWS access key ID detected",
	"secret-github-token":       "Potential GitHub token detected",
	"secret-private-key":        "PEM private key header detected",
	"secret-slack-token":        "Potential Slack token detected",
	"cvss-invalid-vector":       "Malformed CVSS v3.1 vector string",
	"cvss-score-mismatch":       "Claimed CVSS score disagrees with calculated base score",
	"patch-crlf":                "Unified diff contains CRLF line endings",
	"patch-trailing-whitespace": "Unified diff added line ends with trailing whitespace",
	"patch-invalid-diff":        "Patch file is missing standard unified diff headers",
	"patch-git-apply-failed":    "Patch does not apply cleanly to target checkout",
	"zip-corrupt":               "ZIP archive could not be opened",
	"zip-unsafe-entry-path":     "ZIP archive entry uses path traversal or absolute path",
	"zip-unreadable-entry":      "ZIP archive entry could not be read",
	"zip-size-limit":            "ZIP archive uncompressed text exceeds inspection limit",
}

// Write serializes lint findings as indented SARIF v2.1.0 JSON.
func Write(w io.Writer, toolVersion string, findings []lint.Finding) error {
	seenRules := make(map[string]struct{})
	results := make([]Result, 0, len(findings))

	for _, f := range findings {
		seenRules[f.Rule] = struct{}{}
		level := "warning"
		if f.Severity == lint.SeverityError {
			level = "error"
		}
		loc := Location{
			PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: strings.ReplaceAll(filepath.ToSlash(f.File), "\\", "/")},
			},
		}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &Region{StartLine: f.Line}
		}
		results = append(results, Result{
			RuleID:    f.Rule,
			Level:     level,
			Message:   Message{Text: f.Message},
			Locations: []Location{loc},
		})
	}

	ruleIDs := make([]string, 0, len(seenRules))
	for id := range seenRules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	rules := make([]Rule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		desc := ruleDescriptions[id]
		if desc == "" {
			desc = id
		}
		rules = append(rules, Rule{
			ID:               id,
			ShortDescription: Message{Text: desc},
		})
	}

	doc := Log{
		Schema:  schemaURI,
		Version: "2.1.0",
		Runs: []Run{{
			Tool: Tool{
				Driver: Driver{
					Name:           "cvd-hygiene-lint",
					Version:        toolVersion,
					InformationURI: "https://github.com/walterwagner/cvd-hygiene-lint",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
