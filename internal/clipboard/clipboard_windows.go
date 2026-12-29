//go:build windows

package clipboard

import (
	"fmt"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002

	openMaxRetries = 12
	openRetryDelay = 15 * time.Millisecond
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procEmptyClipboard   = user32.NewProc("EmptyClipboard")
	procGetClipboardData = user32.NewProc("GetClipboardData")
	procSetClipboardData = user32.NewProc("SetClipboardData")
	procIsClipboardFmt   = user32.NewProc("IsClipboardFormatAvailable")

	procGlobalAlloc  = kernel32.NewProc("GlobalAlloc")
	procGlobalFree   = kernel32.NewProc("GlobalFree")
	procGlobalLock   = kernel32.NewProc("GlobalLock")
	procGlobalUnlock = kernel32.NewProc("GlobalUnlock")
	procGlobalSize   = kernel32.NewProc("GlobalSize")
	procRtlMoveMem   = kernel32.NewProc("RtlMoveMemory")
)

type windowsClipboard struct{}

// NewSystem returns the native Win32 clipboard implementation.
func NewSystem() Clipboard {
	return &windowsClipboard{}
}

func openClipboardWithRetry() error {
	var lastErr error
	for i := 0; i < openMaxRetries; i++ {
		r, _, err := procOpenClipboard.Call(0)
		if r != 0 {
			return nil
		}
		lastErr = err
		time.Sleep(openRetryDelay)
	}
	return fmt.Errorf("OpenClipboard failed after %d retries: %w", openMaxRetries, lastErr)
}

func (c *windowsClipboard) ReadText() (string, error) {
	if err := openClipboardWithRetry(); err != nil {
		return "", err
	}
	defer procCloseClipboard.Call()

	avail, _, _ := procIsClipboardFmt.Call(cfUnicodeText)
	if avail == 0 {
		return "", nil
	}

	hMem, _, err := procGetClipboardData.Call(cfUnicodeText)
	if hMem == 0 {
		return "", fmt.Errorf("GetClipboardData(CF_UNICODETEXT) failed: %w", err)
	}

	sizeBytes, _, _ := procGlobalSize.Call(hMem)
	if sizeBytes == 0 {
		return "", nil
	}

	ptr, _, err := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return "", fmt.Errorf("GlobalLock failed: %w", err)
	}
	defer procGlobalUnlock.Call(hMem)

	maxUnits := int(sizeBytes / 2)
	if maxUnits <= 0 {
		return "", nil
	}
	buf := make([]uint16, maxUnits)
	procRtlMoveMem.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, uintptr(maxUnits*2))

	// Find null terminator.
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}
	return string(utf16.Decode(buf[:n])), nil
}

func (c *windowsClipboard) WriteText(text string) error {
	encoded := utf16.Encode([]rune(text))
	// Append null terminator.
	encoded = append(encoded, 0)
	byteLen := uintptr(len(encoded) * 2)

	hMem, _, err := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc failed: %w", err)
	}

	ptr, _, err := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed: %w", err)
	}
	procRtlMoveMem.Call(ptr, uintptr(unsafe.Pointer(&encoded[0])), byteLen)
	procGlobalUnlock.Call(hMem)

	if err := openClipboardWithRetry(); err != nil {
		procGlobalFree.Call(hMem)
		return err
	}
	defer procCloseClipboard.Call()

	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("EmptyClipboard failed: %w", err)
	}

	if r, _, err := procSetClipboardData.Call(cfUnicodeText, hMem); r == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData failed: %w", err)
	}
	// Ownership of hMem transfers to the system on success; do not free.
	return nil
}
