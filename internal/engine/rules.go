package engine

import "regexp"

// Rule describes a single secret or PII detection pattern.
type Rule struct {
	ID            string
	Regex         *regexp.Regexp
	Group         int     // Capture group containing the secret value (0 = full match).
	MinEntropy    float64 // If > 0, require ShannonEntropy >= MinEntropy.
	MinLength     int     // If > 0, require len(value) >= MinLength.
	SuppressHex   bool    // Suppress 40/64-char pure hex strings (SHA-1/SHA-256).
	AllowLowRatio bool    // Skip generic false-positive checks for structural blocks like PEM.
	IsPII         bool
}

// BuiltinRules returns the ordered high-confidence secret detection rules.
func BuiltinRules() []Rule {
	return []Rule{
		{
			ID:            "PEM_PRIVATE_KEY",
			Regex:         regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`),
			Group:         0,
			AllowLowRatio: true,
		},
		{
			ID:          "ANTHROPIC_KEY",
			Regex:       regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{16,}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "STRIPE_KEY",
			Regex:       regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "OPENAI_KEY",
			Regex:       regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "GITHUB_TOKEN",
			Regex:       regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "AWS_ACCESS_KEY",
			Regex:       regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "AWS_SECRET_KEY",
			Regex:       regexp.MustCompile(`(?i)aws_secret_access_key["'\s:=]+([A-Za-z0-9/+=]{40})`),
			Group:       1,
			SuppressHex: false,
		},
		{
			ID:          "GOOGLE_API_KEY",
			Regex:       regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "SLACK_TOKEN",
			Regex:       regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "HUGGINGFACE_TOKEN",
			Regex:       regexp.MustCompile(`\bhf_[0-9A-Za-z]{20,}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "JWT_TOKEN",
			Regex:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
			Group:       0,
			SuppressHex: true,
		},
		{
			ID:          "DB_CONN_PASSWORD",
			Regex:       regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^:/@\s"']+:([^\s"'/]+)@[A-Za-z0-9.\[\]:-]+`),
			Group:       1,
			SuppressHex: false,
		},
		{
			ID:          "URL_AUTH_PASSWORD",
			Regex:       regexp.MustCompile(`(?i)\bhttps?://[^:/@\s"']+:([^\s"'/]+)@[A-Za-z0-9.\[\]:-]+`),
			Group:       1,
			SuppressHex: false,
		},
		{
			ID:          "AUTH_HEADER",
			Regex:       regexp.MustCompile(`(?i)\bauthorization["']?\s*[:=]\s*["']?(?:bearer|basic)\s+([^\s"',;]+)`),
			Group:       1,
			MinLength:   8,
			SuppressHex: true,
		},
		{
			ID:          "GENERIC_SECRET",
			Regex:       regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|secret|token)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=_.-]{16,})["']?`),
			Group:       1,
			MinLength:   16,
			MinEntropy:  3.5,
			SuppressHex: false,
		},
	}
}

// PIIRules returns optional personal identifiable information rules enabled by --pii.
func PIIRules() []Rule {
	return []Rule{
		{
			ID:            "EMAIL",
			Regex:         regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
			Group:         0,
			AllowLowRatio: true,
			IsPII:         true,
		},
		{
			ID:            "CN_PHONE",
			Regex:         regexp.MustCompile(`(?:^|[^0-9])(1[3-9][0-9]{9})(?:[^0-9]|$)`),
			Group:         1,
			AllowLowRatio: true,
			IsPII:         true,
		},
		{
			ID:            "IPV4",
			Regex:         regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\b`),
			Group:         0,
			AllowLowRatio: true,
			IsPII:         true,
		},
		{
			ID:            "LOCAL_PATH",
			Regex:         regexp.MustCompile(`(?:[A-Za-z]:\\Users\\[^\\/:*?"<>|\r\n]+|/Users/[^/\s"':,;]+|/home/[^/\s"':,;]+)`),
			Group:         0,
			AllowLowRatio: true,
			IsPII:         true,
		},
	}
}
