package cvss

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Vector represents a parsed CVSS v3.1 Base Metric vector.
type Vector struct {
	Raw string
	AV  string
	AC  string
	PR  string
	UI  string
	S   string
	C   string
	I   string
	A   string
}

var vectorTokenRe = regexp.MustCompile(`CVSS:3\.1/[A-Za-z0-9:/_-]+`)

// Parse validates and parses a CVSS v3.1 base vector string.
func Parse(raw string) (Vector, error) {
	if !strings.HasPrefix(raw, "CVSS:3.1/") {
		return Vector{}, fmt.Errorf("vector must start with CVSS:3.1/")
	}
	parts := strings.Split(raw[len("CVSS:3.1/"):], "/")
	seen := make(map[string]string, len(parts))
	for _, p := range parts {
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 || kv[0] == "" || kv[1] == "" {
			return Vector{}, fmt.Errorf("invalid metric segment %q", p)
		}
		if _, dup := seen[kv[0]]; dup {
			return Vector{}, fmt.Errorf("duplicate metric %q", kv[0])
		}
		seen[kv[0]] = kv[1]
	}

	required := []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
	for _, k := range required {
		if _, ok := seen[k]; !ok {
			return Vector{}, fmt.Errorf("missing required base metric %q", k)
		}
	}

	v := Vector{
		Raw: raw,
		AV:  seen["AV"],
		AC:  seen["AC"],
		PR:  seen["PR"],
		UI:  seen["UI"],
		S:   seen["S"],
		C:   seen["C"],
		I:   seen["I"],
		A:   seen["A"],
	}
	if _, err := v.BaseScore(); err != nil {
		return Vector{}, err
	}
	return v, nil
}

// BaseScore computes the official FIRST.org CVSS v3.1 Base Score (0.0 - 10.0).
func (v Vector) BaseScore() (float64, error) {
	av, ok := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[v.AV]
	if !ok {
		return 0, fmt.Errorf("invalid AV value %q", v.AV)
	}
	ac, ok := map[string]float64{"L": 0.77, "H": 0.44}[v.AC]
	if !ok {
		return 0, fmt.Errorf("invalid AC value %q", v.AC)
	}
	if v.S != "U" && v.S != "C" {
		return 0, fmt.Errorf("invalid S value %q", v.S)
	}
	var prMap map[string]float64
	if v.S == "U" {
		prMap = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	} else {
		prMap = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	}
	pr, ok := prMap[v.PR]
	if !ok {
		return 0, fmt.Errorf("invalid PR value %q", v.PR)
	}
	ui, ok := map[string]float64{"N": 0.85, "R": 0.62}[v.UI]
	if !ok {
		return 0, fmt.Errorf("invalid UI value %q", v.UI)
	}
	ciaMap := map[string]float64{"N": 0.0, "L": 0.22, "H": 0.56}
	c, ok := ciaMap[v.C]
	if !ok {
		return 0, fmt.Errorf("invalid C value %q", v.C)
	}
	iVal, ok := ciaMap[v.I]
	if !ok {
		return 0, fmt.Errorf("invalid I value %q", v.I)
	}
	a, ok := ciaMap[v.A]
	if !ok {
		return 0, fmt.Errorf("invalid A value %q", v.A)
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - iVal) * (1.0 - a))
	var impact float64
	if v.S == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0.0, nil
	}

	exploitability := 8.22 * av * ac * pr * ui
	var rawScore float64
	if v.S == "U" {
		rawScore = math.Min(impact+exploitability, 10.0)
	} else {
		rawScore = math.Min(1.08*(impact+exploitability), 10.0)
	}
	return roundup(rawScore), nil
}

// Severity returns the FIRST.org qualitative severity rating for a Base Score.
func Severity(score float64) string {
	switch {
	case score == 0.0:
		return "None"
	case score <= 3.9:
		return "Low"
	case score <= 6.9:
		return "Medium"
	case score <= 8.9:
		return "High"
	default:
		return "Critical"
	}
}

// roundup implements the exact FIRST.org CVSS v3.1 Appendix A integer Roundup function.
func roundup(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return (math.Floor(float64(intInput)/10000.0) + 1.0) / 10.0
}

// LineMatch captures a CVSS v3.1 vector found on a specific line along with any
// nearby numeric score claim (for example, "7.5 (High)" on the same line).
type LineMatch struct {
	Line         int
	Vector       string
	ClaimedScore *float64
}

var scoreRe = regexp.MustCompile(`\b(10\.0|[0-9]\.[0-9])\b`)

// ExtractFromText scans text line by line for CVSS:3.1/... vectors.
func ExtractFromText(text string) []LineMatch {
	lines := strings.Split(text, "\n")
	var matches []LineMatch
	for idx, line := range lines {
		locs := vectorTokenRe.FindAllStringIndex(line, -1)
		for _, loc := range locs {
			vecStr := strings.TrimRight(line[loc[0]:loc[1]], ".,;)")
			m := LineMatch{
				Line:   idx + 1,
				Vector: vecStr,
			}
			// Look for a numeric score on the same line outside the vector token itself.
			stripped := line[:loc[0]] + " " + line[loc[1]:]
			// Remove version markers like "3.1" or "v3.1" before scanning for base scores.
			stripped = strings.ReplaceAll(stripped, "v3.1", " ")
			stripped = strings.ReplaceAll(stripped, "CVSS 3.1", " ")
			stripped = strings.ReplaceAll(stripped, "CVSS3.1", " ")
			if sm := scoreRe.FindStringSubmatch(stripped); len(sm) == 2 {
				if parsed, err := strconv.ParseFloat(sm[1], 64); err == nil {
					m.ClaimedScore = &parsed
				}
			}
			matches = append(matches, m)
		}
	}
	return matches
}
