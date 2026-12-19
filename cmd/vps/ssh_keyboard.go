package main

import (
	"bytes"
	"io"
	"os/exec"
)

// A remote TUI can enable key-up reporting on both screen buffers. On
// Windows Terminal those events can reach PowerShell as new keystrokes
// after a disconnect, even if SSH's final VT reset did not take effect.
// Suppress only Kitty keyboard negotiation, not arbitrary CSI ... u (which
// also includes cursor restore). SSH can split a sequence across writes.
type sshKeyboardFilter struct {
	dst     io.Writer
	pending []byte
	buf     []byte
}

func (w *sshKeyboardFilter) Write(p []byte) (int, error) {
	if len(w.pending) == 0 && bytes.IndexByte(p, '\x1b') < 0 {
		return w.dst.Write(p)
	}
	out := w.buf[:0]
	for _, b := range p {
		switch {
		case b == '\x1b':
			out = append(out, w.pending...)
			w.pending = append(w.pending[:0], b)
			continue
		case len(w.pending) == 1 && b == '[':
		case len(w.pending) == 2 && (b == '>' || b == '=' || b == '<' || b == '?'):
		case len(w.pending) >= 3 && b == 'u':
			// Push, set, pop, or query. Reporting the protocol as
			// unavailable lets applications use their legacy bindings.
			w.pending = w.pending[:0]
			continue
		case len(w.pending) >= 3 && len(w.pending) < 32 && (b >= '0' && b <= '9' || b == ';'):
		default:
			out = append(out, w.pending...)
			w.pending = w.pending[:0]
			out = append(out, b)
			continue
		}
		w.pending = append(w.pending, b)
	}
	w.buf = out[:0]
	if len(out) > 0 {
		n, err := w.dst.Write(out)
		if err != nil {
			return 0, err
		}
		if n != len(out) {
			return 0, io.ErrShortWrite
		}
	}
	return len(p), nil
}

// Keep stdin attached to the console for OpenSSH's raw mode, resize events
// and Ctrl+C. os/exec waits for its stdout copier before console cleanup.
func runWithKeyboardFilter(cmd *exec.Cmd) error {
	filter := &sshKeyboardFilter{dst: cmd.Stdout}
	cmd.Stdout = filter
	err := cmd.Run()
	cmd.Stdout = filter.dst
	// Do not forward a partial escape on disconnect. It could consume the
	// first character of the shell prompt or part of the reset sequence.
	return err
}
