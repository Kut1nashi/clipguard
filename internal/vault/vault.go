package vault

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DefaultTTL is the default lifetime for reversible mapping files.
const DefaultTTL = 30 * time.Minute

// ErrExpired is returned when attempting to load an expired mapping file.
var ErrExpired = errors.New("mapping vault expired and was removed")

// Session stores reversible placeholder-to-secret mappings with TTL metadata.
type Session struct {
	Version   int               `json:"version"`
	CreatedAt time.Time         `json:"created_at"`
	ExpiresAt time.Time         `json:"expires_at"`
	Mappings  map[string]string `json:"mappings"`
}

// DefaultMapPath returns a user-scoped temporary path inside os.TempDir().
func DefaultMapPath() string {
	return filepath.Join(os.TempDir(), "clipguard-session.json")
}

// Save writes the mapping session atomically with 0600 permissions.
func Save(path string, mappings map[string]string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	now := time.Now().UTC()
	sess := Session{
		Version:   1,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		Mappings:  mappings,
	}
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Load reads a mapping session, rejecting and removing it if expired.
func Load(path string) (Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Session{}, err
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return Session{}, fmt.Errorf("invalid mapping file %s: %w", path, err)
	}
	if !sess.ExpiresAt.IsZero() && time.Now().UTC().After(sess.ExpiresAt) {
		_ = Purge(path)
		return Session{}, ErrExpired
	}
	if sess.Mappings == nil {
		sess.Mappings = make(map[string]string)
	}
	return sess, nil
}

// Restore replaces placeholders in text with original secret values,
// ordering replacements by placeholder length descending to avoid prefix collisions.
func Restore(text string, mappings map[string]string) (string, int) {
	if len(mappings) == 0 || text == "" {
		return text, 0
	}
	keys := make([]string, 0, len(mappings))
	for k := range mappings {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})

	out := text
	replaced := 0
	for _, k := range keys {
		if c := strings.Count(out, k); c > 0 {
			out = strings.ReplaceAll(out, k, mappings[k])
			replaced += c
		}
	}
	return out, replaced
}

// Purge overwrites the mapping file with random bytes before deleting it.
func Purge(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	size := info.Size()
	if size > 0 {
		noise := make([]byte, size)
		if _, err := rand.Read(noise); err == nil {
			_ = os.WriteFile(path, noise, 0o600)
		}
	}
	return os.Remove(path)
}
