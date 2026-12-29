package engine

import (
	"bytes"
	"encoding/json"
	"strings"
)

// redactJSON attempts to parse input as valid JSON and redact only string values
// while keeping keys untouched and preserving valid JSON syntax.
func (e *Engine) redactJSON(input string) (string, bool) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return input, false
	}
	if !json.Valid([]byte(trimmed)) {
		return input, false
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return input, false
	}

	transformed := e.walkJSON(root, "")

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if strings.Contains(input, "\n") {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(transformed); err != nil {
		return input, false
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	if strings.HasSuffix(input, "\n") {
		out += "\n"
	}
	return out, true
}

func (e *Engine) walkJSON(node any, keyHint string) any {
	switch v := node.(type) {
	case map[string]any:
		res := make(map[string]any, len(v))
		for k, val := range v {
			res[k] = e.walkJSON(val, k)
		}
		return res
	case []any:
		res := make([]any, len(v))
		for i, val := range v {
			res[i] = e.walkJSON(val, keyHint)
		}
		return res
	case string:
		// First try normal rule-based redaction on the string value itself.
		redacted := e.redactPlain(v)
		if redacted != v {
			return redacted
		}
		// Contextual check: if the JSON key itself looks sensitive, check entropy.
		if keyHint != "" && isSensitiveKeyName(keyHint) && len(v) >= 16 && ShannonEntropy(v) >= 3.5 {
			if !isFalsePositive(v, false, e.allowlist) {
				return e.placeholderFor("GENERIC_SECRET", v)
			}
		}
		return v
	default:
		return v
	}
}

func isSensitiveKeyName(key string) bool {
	k := strings.ToLower(key)
	for _, sub := range []string{
		"api_key", "apikey", "secret", "password", "passwd",
		"access_token", "auth_token", "private_key", "client_secret", "token",
	} {
		if strings.Contains(k, sub) {
			return true
		}
	}
	return false
}
