package sarif

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/walterwagner/cvd-hygiene-lint/internal/lint"
)

func TestWriteProducesValidSARIF210(t *testing.T) {
	findings := []lint.Finding{
		{
			File:     "reports\\draft.md",
			Line:     12,
			Rule:     "cvss-score-mismatch",
			Severity: lint.SeverityError,
			Message:  "claimed score 9.8 does not match vector",
		},
		{
			File:     "fix.patch",
			Line:     4,
			Rule:     "patch-trailing-whitespace",
			Severity: lint.SeverityWarning,
			Message:  "trailing whitespace on added line",
		},
	}

	var buf bytes.Buffer
	if err := Write(&buf, "0.1.0", findings); err != nil {
		t.Fatalf("Write() error: %v", err)
	}

	var parsed Log
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}
	if parsed.Version != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %q", parsed.Version)
	}
	if len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 2 {
		t.Fatalf("unexpected runs/results: %+v", parsed)
	}
	if got := parsed.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "reports/draft.md" {
		t.Fatalf("expected slash-normalized URI, got %q", got)
	}
	if got := parsed.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.StartLine; got != 12 {
		t.Fatalf("expected line 12, got %d", got)
	}
	if len(parsed.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("expected 2 deduplicated rules, got %d", len(parsed.Runs[0].Tool.Driver.Rules))
	}
}
