package clipboard

import (
	"errors"
	"os"
	"testing"
)

func TestMemoryClipboardRoundTrip(t *testing.T) {
	m := &MemoryClipboard{}
	want := "hello 中文 🚀\nline2"
	if err := m.WriteText(want); err != nil {
		t.Fatalf("WriteText failed: %v", err)
	}
	got, err := m.ReadText()
	if err != nil {
		t.Fatalf("ReadText failed: %v", err)
	}
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMemoryClipboardErrors(t *testing.T) {
	sentinel := errors.New("boom")
	m := &MemoryClipboard{ReadErr: sentinel, WriteErr: sentinel}
	if _, err := m.ReadText(); !errors.Is(err, sentinel) {
		t.Fatalf("expected ReadErr, got %v", err)
	}
	if err := m.WriteText("x"); !errors.Is(err, sentinel) {
		t.Fatalf("expected WriteErr, got %v", err)
	}
}

// TestSystemClipboardRoundTrip is opt-in so normal unit tests never touch
// the user's real clipboard. When enabled, it backs up and restores in defer.
func TestSystemClipboardRoundTrip(t *testing.T) {
	if os.Getenv("CLIPGUARD_TEST_SYSTEM_CLIPBOARD") != "1" {
		t.Skip("set CLIPGUARD_TEST_SYSTEM_CLIPBOARD=1 to run host clipboard roundtrip test")
	}
	cb := NewSystem()
	orig, err := cb.ReadText()
	if err != nil {
		t.Fatalf("backup ReadText failed: %v", err)
	}
	defer func() {
		_ = cb.WriteText(orig)
	}()

	payload := "clipguard-test-中文-🔒\nsecond-line"
	if err := cb.WriteText(payload); err != nil {
		t.Fatalf("WriteText failed: %v", err)
	}
	got, err := cb.ReadText()
	if err != nil {
		t.Fatalf("ReadText failed: %v", err)
	}
	if got != payload {
		t.Fatalf("got %q, want %q", got, payload)
	}
}
