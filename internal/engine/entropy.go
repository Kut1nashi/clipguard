package engine

import (
	"math"
	"regexp"
	"strings"
)

var (
	reUUID        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex40Or64   = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
	rePlaceholder = regexp.MustCompile(`^<[A-Z][A-Z0-9_]*_\d+>$`)
)

var defaultAllowSubstrings = []string{
	"example",
	"changeme",
	"your_api_key",
	"your-api-key",
	"your_key_here",
	"your-key-here",
	"your_token",
	"your-token",
	"your_secret",
	"your-secret",
	"your_password",
	"your-password",
	"placeholder",
	"replace_me",
	"replace-me",
	"insert_here",
	"insert-here",
	"todo",
	"<redacted",
	"redacted",
	"dummy",
	"sample_key",
	"sample-key",
	"fake_key",
	"fake-key",
}

// ShannonEntropy computes the Shannon entropy in bits per byte of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// isFalsePositive returns true if the candidate value should be suppressed.
// allowHexHash suppresses 40/64-char pure hex hashes (Git SHA / SHA256) when true.
func isFalsePositive(val string, allowHexHash bool, customAllowlist []string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	if rePlaceholder.MatchString(trimmed) {
		return true
	}
	if reUUID.MatchString(trimmed) {
		return true
	}
	if allowHexHash && reHex40Or64.MatchString(trimmed) {
		return true
	}
	lower := strings.ToLower(trimmed)
	if isRepeatedChar(lower) {
		return true
	}
	// Suppress strings that are mostly 'x' or '*' mask characters.
	if isMostlyMask(lower) {
		return true
	}
	for _, sub := range defaultAllowSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	for _, entry := range customAllowlist {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e != "" && (lower == e || strings.Contains(lower, e)) {
			return true
		}
	}
	return false
}

func isRepeatedChar(s string) bool {
	if len(s) < 8 {
		return false
	}
	first := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return true
}

func isMostlyMask(s string) bool {
	if len(s) < 6 {
		return false
	}
	maskCount := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 'x', '*', '.', '-':
			maskCount++
		}
	}
	return float64(maskCount)/float64(len(s)) >= 0.75
}

// MaskPreview produces a safe redacted preview for check output.
func MaskPreview(val string) string {
	val = strings.ReplaceAll(val, "\r", "")
	val = strings.ReplaceAll(val, "\n", " ")
	runes := []rune(val)
	if len(runes) <= 8 {
		return "***"
	}
	return string(runes[:4]) + "..." + string(runes[len(runes)-4:])
}
