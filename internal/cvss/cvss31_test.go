package cvss

import "testing"

func TestBaseScoreOfficialVectors(t *testing.T) {
	cases := []struct {
		name     string
		vector   string
		expected float64
		severity string
	}{
		{
			name:     "critical_network_unchanged",
			vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			expected: 9.8,
			severity: "Critical",
		},
		{
			name:     "high_network_dos",
			vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
			expected: 7.5,
			severity: "High",
		},
		{
			name:     "high_scope_changed_ui_required",
			vector:   "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
			expected: 7.6,
			severity: "High",
		},
		{
			name:     "high_scope_changed_pr_high",
			vector:   "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:N",
			expected: 8.7,
			severity: "High",
		},
		{
			name:     "medium_local_low_integrity",
			vector:   "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
			expected: 4.7,
			severity: "Medium",
		},
		{
			name:     "zero_impact_scores_zero",
			vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			expected: 0.0,
			severity: "None",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := Parse(tc.vector)
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tc.vector, err)
			}
			got, err := v.BaseScore()
			if err != nil {
				t.Fatalf("BaseScore() unexpected error: %v", err)
			}
			if got != tc.expected {
				t.Fatalf("BaseScore(%q) = %.1f, want %.1f", tc.vector, got, tc.expected)
			}
			if sev := Severity(got); sev != tc.severity {
				t.Fatalf("Severity(%.1f) = %q, want %q", got, sev, tc.severity)
			}
		})
	}
}

func TestParseRejectsInvalidVectors(t *testing.T) {
	bad := []string{
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
		"CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	}
	for _, vec := range bad {
		if _, err := Parse(vec); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", vec)
		}
	}
}

func TestExtractFromTextFindsClaimedScore(t *testing.T) {
	doc := "- **CVSS v3.1:** **7.6 (High)** (`CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N`)\n"
	matches := ExtractFromText(doc)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}
	if matches[0].ClaimedScore == nil || *matches[0].ClaimedScore != 7.6 {
		t.Fatalf("expected claimed score 7.6, got %v", matches[0].ClaimedScore)
	}
}
