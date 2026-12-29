package clipboard

import "errors"

// ErrUnavailable indicates no usable system clipboard backend was found.
var ErrUnavailable = errors.New("clipboard backend unavailable")

// Clipboard abstracts UTF-8 text read/write access to a clipboard.
type Clipboard interface {
	ReadText() (string, error)
	WriteText(text string) error
}

// MemoryClipboard is an in-memory implementation used for safe unit testing.
type MemoryClipboard struct {
	Content  string
	ReadErr  error
	WriteErr error
}

// ReadText returns the stored string or ReadErr.
func (m *MemoryClipboard) ReadText() (string, error) {
	if m.ReadErr != nil {
		return "", m.ReadErr
	}
	return m.Content, nil
}

// WriteText updates the stored string or returns WriteErr.
func (m *MemoryClipboard) WriteText(text string) error {
	if m.WriteErr != nil {
		return m.WriteErr
	}
	m.Content = text
	return nil
}
