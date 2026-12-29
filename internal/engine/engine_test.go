package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kut1nashi/clipguard/internal/vault"
)

func TestHighConfidenceSecretsDetectionAndRestore(t *testing.T) {
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n-----END RSA PRIVATE KEY-----"
	cases := []struct {
		name   string
		input  string
		secret string
		ruleID string
	}{
		{"PEM", pemKey, pemKey, "PEM_PRIVATE_KEY"},
		{"OpenAI", "OPENAI_API_KEY=sk-proj-1234567890abcdefGHIJKLMN", "sk-proj-1234567890abcdefGHIJKLMN", "OPENAI_KEY"},
		{"OpenAILegacy", "key=sk-AbCdEfGhIjKlMnOpQrStUvWx", "sk-AbCdEfGhIjKlMnOpQrStUvWx", "OPENAI_KEY"},
		{"Anthropic", "ANTHROPIC_API_KEY=sk-ant-api03-abcdef1234567890xyz", "sk-ant-api03-abcdef1234567890xyz", "ANTHROPIC_KEY"},
		{"GitHubClassic", "token=ghp_1234567890abcdefGHIJKL1234", "ghp_1234567890abcdefGHIJKL1234", "GITHUB_TOKEN"},
		{"GitHubFineGrained", "gh=github_pat_11ABCDEFG0123456789_abcdefghijkl", "github_pat_11ABCDEFG0123456789_abcdefghijkl", "GITHUB_TOKEN"},
		{"AWSAccessKey", "id=AKIA9X2K4M7P1Q8R3T5V", "AKIA9X2K4M7P1Q8R3T5V", "AWS_ACCESS_KEY"},
		{"AWSSecretKey", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9a8b7c6d5", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9a8b7c6d5", "AWS_SECRET_KEY"},
		{"GoogleAPIKey", "AIzaSyD1234567890abcdefghijklmnopqrstUV", "AIzaSyD1234567890abcdefghijklmnopqrstUV", "GOOGLE_API_KEY"},
		{"SlackBot", "slack=xoxb-1234567890-abcdefGHIJKL", "xoxb-1234567890-abcdefGHIJKL", "SLACK_TOKEN"},
		{"StripeLive", "stripe=sk_live_51H9xYzAbCdEfGhIjKl", "sk_live_51H9xYzAbCdEfGhIjKl", "STRIPE_KEY"},
		{"StripeRestricted", "stripe=rk_live_51H9xYzAbCdEfGhIjKl", "rk_live_51H9xYzAbCdEfGhIjKl", "STRIPE_KEY"},
		{"HuggingFace", "hf=hf_AbCdEfGhIjKlMnOpQrStUvWx", "hf_AbCdEfGhIjKlMnOpQrStUvWx", "HUGGINGFACE_TOKEN"},
		{"JWT", "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "JWT_TOKEN"},
		{"AuthBearer", "Authorization: Bearer mySuperSecretBearerToken99", "mySuperSecretBearerToken99", "AUTH_HEADER"},
		{"PostgresURL", "postgres://appuser:S3cr3tP@ssw0rd!@db.internal:5432/prod", "S3cr3tP@ssw0rd!", "DB_CONN_PASSWORD"},
		{"MySQLURL", "mysql://root:dbPass987654@localhost:3306/app", "dbPass987654", "DB_CONN_PASSWORD"},
		{"MongoSRV", "mongodb+srv://admin:m0ng0Secret!@cluster.internal/db", "m0ng0Secret!", "DB_CONN_PASSWORD"},
		{"RedisURL", "rediss://default:redisPass_9988@cache.internal:6380", "redisPass_9988", "DB_CONN_PASSWORD"},
		{"AMQPURL", "amqp://mq:amqpPass_1122@broker.internal:5672/", "amqpPass_1122", "DB_CONN_PASSWORD"},
		{"URLAuth", "https://alice:ProxyPass998877@proxy.internal:8080/path", "ProxyPass998877", "URL_AUTH_PASSWORD"},
		{"GenericHighEntropy", `api_key = "Z9xK2mP7qR4tV8wY1aB5cD3eF6gH"`, "Z9xK2mP7qR4tV8wY1aB5cD3eF6gH", "GENERIC_SECRET"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng := New(Options{})
			redacted, stats := eng.Redact(tc.input)
			if stats.Total == 0 {
				t.Fatalf("expected detection for %s, got 0 hits on %q", tc.name, tc.input)
			}
			if strings.Contains(redacted, tc.secret) {
				t.Fatalf("secret %q leaked in redacted output %q", tc.secret, redacted)
			}
			if stats.ByRule[tc.ruleID] == 0 {
				// Note: AWS_ACCESS_KEY containing "EXAMPLE" may be filtered; adjust test input check cleanly.
				t.Fatalf("expected rule %s hit, got %+v", tc.ruleID, stats.ByRule)
			}
			restored, count := vault.Restore(redacted, eng.Mapping())
			if count == 0 || restored != tc.input {
				t.Fatalf("roundtrip mismatch: count=%d got=%q want=%q", count, restored, tc.input)
			}
		})
	}
}

func TestFalsePositiveSuppression(t *testing.T) {
	clean := strings.Join([]string{
		"request_id = 550e8400-e29b-41d4-a716-446655440000",
		"commit = 4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		"sha256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"api_key = your_api_key_here",
		"password = changeme",
		"token = xxxxxxxxxxxxxxxxxxxxxxxx",
		"secret = <REDACTED_SECRET>",
		"normal_word = internationalization",
		"func CalculateTotalPrice(items []LineItem) float64 { return 0 }",
	}, "\n")

	eng := New(Options{})
	out, stats := eng.Redact(clean)
	if stats.Total != 0 {
		t.Fatalf("expected 0 false positives, got %d (%+v)\noutput:\n%s", stats.Total, stats.ByRule, out)
	}
	if findings := eng.Check(clean); len(findings) != 0 {
		t.Fatalf("expected 0 check findings, got %+v", findings)
	}
}

func TestDeterministicStablePlaceholders(t *testing.T) {
	k1 := "sk-proj-1111111111AAAAAAAAAA"
	k2 := "sk-proj-2222222222BBBBBBBBBB"
	input := "err1 token=" + k1 + "\nerr2 token=" + k2 + "\nerr3 token=" + k1 + "\n"

	eng := New(Options{})
	out, stats := eng.Redact(input)
	if stats.Unique != 2 || stats.Total != 3 {
		t.Fatalf("expected unique=2 total=3, got %+v", stats)
	}
	want := "err1 token=<OPENAI_KEY_1>\nerr2 token=<OPENAI_KEY_2>\nerr3 token=<OPENAI_KEY_1>\n"
	if out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	restored, _ := vault.Restore(out, eng.Mapping())
	if restored != input {
		t.Fatalf("restore mismatch:\ngot:  %q\nwant: %q", restored, input)
	}
}

func TestJSONAwarePreservesSyntaxAndKeys(t *testing.T) {
	input := `{
  "api_key": "sk-proj-9999999999ZZZZZZZZZZ",
  "user": "alice",
  "id": 9007199254740993,
  "nested": {
    "authorization": "Bearer superSecretTokenValue1234",
    "custom_secret": "Q1w2E3r4T5y6U7i8O9p0A1s2"
  }
}`
	eng := New(Options{JSONAware: true})
	out, stats := eng.Redact(input)
	if !stats.JSONOut {
		t.Fatalf("expected JSONOut=true")
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("output is not valid JSON:\n%s", out)
	}
	if strings.Contains(out, `\u003c`) {
		t.Fatalf("expected unescaped HTML brackets in JSON output:\n%s", out)
	}
	if !strings.Contains(out, `"api_key": "<OPENAI_KEY_1>"`) {
		t.Fatalf("expected key preserved and value redacted:\n%s", out)
	}
	if !strings.Contains(out, "9007199254740993") {
		t.Fatalf("expected large integer precision preserved:\n%s", out)
	}
}

func TestPIIRulesOptional(t *testing.T) {
	sample := `contact alice@example.com phone 13812345678 host 10.0.0.5 path C:\Users\Alice\secret.txt`
	engNoPII := New(Options{EnablePII: false})
	if out, stats := engNoPII.Redact(sample); stats.Total != 0 || out != sample {
		t.Fatalf("PII should be off by default, got %+v %q", stats, out)
	}

	engPII := New(Options{EnablePII: true})
	out, stats := engPII.Redact(sample)
	if stats.ByRule["EMAIL"] != 1 || stats.ByRule["CN_PHONE"] != 1 || stats.ByRule["IPV4"] != 1 || stats.ByRule["LOCAL_PATH"] != 1 {
		t.Fatalf("expected all 4 PII rules to hit, got %+v (out=%q)", stats.ByRule, out)
	}
}

func TestCustomTOMLRulesAndAllowlist(t *testing.T) {
	dir := t.TempDir()
	tomlPath := filepath.Join(dir, "rules.toml")
	content := `
allowlist = ["corp_ALLOWED_TOKEN_000000000"]

[[rules]]
id = "corp_token"
pattern = "corp_[A-Za-z0-9_]{20,}"
`
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadCustomTOML(tomlPath)
	if err != nil {
		t.Fatalf("LoadCustomTOML failed: %v", err)
	}
	eng := New(Options{CustomRules: cfg.Rules, Allowlist: cfg.Allowlist})
	out, stats := eng.Redact("bad=corp_SECRET9999999999999999 ok=corp_ALLOWED_TOKEN_000000000")
	if stats.ByRule["CORP_TOKEN"] != 1 {
		t.Fatalf("expected exactly 1 CORP_TOKEN hit, got %+v (out=%q)", stats.ByRule, out)
	}
	if !strings.Contains(out, "corp_ALLOWED_TOKEN_000000000") {
		t.Fatalf("allowlisted token should remain intact: %q", out)
	}
}
