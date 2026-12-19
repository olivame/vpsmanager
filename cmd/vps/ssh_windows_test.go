package main

import (
	"strings"
	"testing"
)

func TestSSHDisconnectStatus(t *testing.T) {
	for _, code := range []int{0, 1, 2, 127, 130, 254} {
		if sshDisconnected(code) {
			t.Fatalf("shell status %d triggered recovery", code)
		}
	}
	win32Failure := ^uint32(0)
	for _, code := range []int{255, -1, int(win32Failure)} {
		if !sshDisconnected(code) {
			t.Fatalf("missed SSH failure %#x", code)
		}
	}
}

func TestWindowsTerminalRecovery(t *testing.T) {
	before, after, ok := strings.Cut(wtLeaveScreen, "\x1b[?1049l")
	if !ok || !strings.Contains(before, "\x1b[<8u") || !strings.Contains(before, "\x1b[?2026l") {
		t.Fatalf("missing alternate screen recovery: %q", wtLeaveScreen)
	}
	for _, seq := range []string{"\x1b[<8u", "\x1b[?1003l", "\x1b[?1006l", "\x1b[?2004l", "\x1b[?25h"} {
		if !strings.Contains(after+wtRestoreMain, seq) {
			t.Errorf("missing main screen recovery %q", seq)
		}
	}
}
