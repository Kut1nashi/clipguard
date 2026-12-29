//go:build !windows

package clipboard

import (
	"bytes"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

type unixClipboard struct{}

// NewSystem returns a clipboard backend backed by native Unix CLI utilities.
func NewSystem() Clipboard {
	return &unixClipboard{}
}

type unixCmd struct {
	name string
	args []string
}

func detectReadCmd() (unixCmd, error) {
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("pbpaste"); err == nil {
			return unixCmd{name: "pbpaste"}, nil
		}
		return unixCmd{}, fmt.Errorf("%w: pbpaste not found", ErrUnavailable)
	}
	candidates := []unixCmd{
		{name: "wl-paste", args: []string{"--no-newline"}},
		{name: "xclip", args: []string{"-selection", "clipboard", "-out"}},
		{name: "xsel", args: []string{"--clipboard", "--output"}},
	}
	for _, c := range candidates {
		if _, err := exec.LookPath(c.name); err == nil {
			return c, nil
		}
	}
	return unixCmd{}, fmt.Errorf("%w: install wl-clipboard, xclip, or xsel", ErrUnavailable)
}

func detectWriteCmd() (unixCmd, error) {
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("pbcopy"); err == nil {
			return unixCmd{name: "pbcopy"}, nil
		}
		return unixCmd{}, fmt.Errorf("%w: pbcopy not found", ErrUnavailable)
	}
	candidates := []unixCmd{
		{name: "wl-copy"},
		{name: "xclip", args: []string{"-selection", "clipboard", "-in"}},
		{name: "xsel", args: []string{"--clipboard", "--input"}},
	}
	for _, c := range candidates {
		if _, err := exec.LookPath(c.name); err == nil {
			return c, nil
		}
	}
	return unixCmd{}, fmt.Errorf("%w: install wl-clipboard, xclip, or xsel", ErrUnavailable)
}

func (c *unixClipboard) ReadText() (string, error) {
	spec, err := detectReadCmd()
	if err != nil {
		return "", err
	}
	cmd := exec.Command(spec.name, spec.args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s failed: %v (%s)", spec.name, err, strings.TrimSpace(errBuf.String()))
	}
	return out.String(), nil
}

func (c *unixClipboard) WriteText(text string) error {
	spec, err := detectWriteCmd()
	if err != nil {
		return err
	}
	cmd := exec.Command(spec.name, spec.args...)
	cmd.Stdin = strings.NewReader(text)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s failed: %v (%s)", spec.name, err, strings.TrimSpace(errBuf.String()))
	}
	return nil
}
