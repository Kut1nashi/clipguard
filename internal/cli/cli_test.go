package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kut1nashi/clipguard/internal/clipboard"
)

func TestCLIRedactRestoreRoundTripWithMockClipboard(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "session.json")
	orig := "connect with sk-proj-ABCDEF1234567890XYZ123 and ghp_0123456789abcdefghijkl"
	mock := &clipboard.MemoryClipboard{Content: orig}

	var stderr bytes.Buffer
	code := Run([]string{"--clip", "--map", mapPath, "--ttl", "10m"}, Deps{
		Clipboard: mock,
		Stderr:    &stderr,
		Stdout:    &bytes.Buffer{},
	})
	if code != 0 {
		t.Fatalf("redact exit=%d stderr=%s", code, stderr.String())
	}
	if strings.Contains(mock.Content, "sk-proj-") || strings.Contains(mock.Content, "ghp_") {
		t.Fatalf("clipboard still contains secret: %q", mock.Content)
	}

	stderr.Reset()
	code = Run([]string{"restore", "--clip", "--map", mapPath}, Deps{
		Clipboard: mock,
		Stderr:    &stderr,
		Stdout:    &bytes.Buffer{},
	})
	if code != 0 {
		t.Fatalf("restore exit=%d stderr=%s", code, stderr.String())
	}
	if mock.Content != orig {
		t.Fatalf("restored=%q want=%q", mock.Content, orig)
	}

	stderr.Reset()
	code = Run([]string{"purge", "--map", mapPath}, Deps{
		Stderr: &stderr,
		Stdout: &bytes.Buffer{},
	})
	if code != 0 {
		t.Fatalf("purge exit=%d stderr=%s", code, stderr.String())
	}
	if _, err := os.Stat(mapPath); !os.IsNotExist(err) {
		t.Fatalf("expected map file purged")
	}
}

func TestCLICheckExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run([]string{"check"}, Deps{
		Stdin:  strings.NewReader("all clean text with uuid 550e8400-e29b-41d4-a716-446655440000"),
		Stdout: &out,
		Stderr: &errBuf,
	})
	if code != 0 {
		t.Fatalf("expected exit 0 on clean input, got %d (%s)", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Run([]string{"check", "--json"}, Deps{
		Stdin:  strings.NewReader("line1\nOPENAI_API_KEY=sk-proj-1234567890abcdefGHIJKLMN\n"),
		Stdout: &out,
		Stderr: &errBuf,
	})
	if code != 1 {
		t.Fatalf("expected exit 1 on secret input, got %d", code)
	}
	if !json.Valid(out.Bytes()) || !strings.Contains(out.String(), "OPENAI_KEY") {
		t.Fatalf("unexpected check --json output: %s", out.String())
	}
}

func TestCLIDefaultPipeStatsJSON(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run([]string{"--stats-json", "--json-aware"}, Deps{
		Stdin:  strings.NewReader(`{"token":"ghp_1234567890abcdefghijkl"}`),
		Stdout: &out,
		Stderr: &errBuf,
	})
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errBuf.String())
	}
	if !json.Valid(out.Bytes()) {
		t.Fatalf("stdout not valid JSON: %s", out.String())
	}
	if !strings.Contains(errBuf.String(), `"total":1`) {
		t.Fatalf("expected stats JSON on stderr, got %s", errBuf.String())
	}
}
