package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveLoadRestoreAndPrefixSafety(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "map.json")

	mappings := map[string]string{
		"<OPENAI_KEY_1>":  "first-secret",
		"<OPENAI_KEY_10>": "tenth-secret",
	}
	if err := Save(mapPath, mappings, 5*time.Minute); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	sess, err := Load(mapPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	in := "a=<OPENAI_KEY_10> b=<OPENAI_KEY_1> c=<OPENAI_KEY_10>"
	got, count := Restore(in, sess.Mappings)
	want := "a=tenth-secret b=first-secret c=tenth-secret"
	if count != 3 || got != want {
		t.Fatalf("count=%d got=%q want=%q", count, got, want)
	}
}

func TestExpiredVaultRejectedAndRemoved(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "expired.json")

	if err := Save(mapPath, map[string]string{"<K_1>": "v"}, time.Millisecond); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	time.Sleep(15 * time.Millisecond)

	_, err := Load(mapPath)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	if _, statErr := os.Stat(mapPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected expired vault file removed, got %v", statErr)
	}
}

func TestPurgeRemovesFileAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "purge.json")

	if err := Save(mapPath, map[string]string{"<K_1>": "secret-data"}, time.Minute); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if err := Purge(mapPath); err != nil {
		t.Fatalf("first Purge failed: %v", err)
	}
	if _, err := os.Stat(mapPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file still exists after Purge")
	}
	if err := Purge(mapPath); err != nil {
		t.Fatalf("idempotent Purge failed: %v", err)
	}
}
