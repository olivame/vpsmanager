package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestSSHKeyboardFilter(t *testing.T) {
	// Codex enables flags 7 on the main screen and again after switching
	// buffers. Test every split point, including splits in UTF-8 and CSI.
	const ui = "\x1b[?2004h\x1b[?1004h\x1b[?1049h\x1b[?1003h\x1b[?1006h"
	for _, tc := range []struct{ in, want string }{
		{"\x1b[>7u" + ui + "\x1b[>7u\x1b[?u\x1b[c输入你好", ui + "\x1b[c输入你好"},
		{"a\x1b[=7;1ub\x1b[>31uc\x1b[<2ud\x1b[<ue\x1b[>uf", "abcdef"},
		{"\x1b[?1049l\x1b[<u\x1b[?1003l", "\x1b[?1049l\x1b[?1003l"},
		{"\x1b[u\x1b[1;2u\x1b[>4;0m\x1b[?1l\x1b>", "\x1b[u\x1b[1;2u\x1b[>4;0m\x1b[?1l\x1b>"},
		{"\x1b]0;title\x07\x1b[31mtest\x1b[0m", "\x1b]0;title\x07\x1b[31mtest\x1b[0m"},
		{"A\x1b\x1b[>7uB\x1b[?25h", "A\x1bB\x1b[?25h"},
	} {
		for size := 1; size <= len(tc.in); size++ {
			var dst bytes.Buffer
			f := &sshKeyboardFilter{dst: &dst}
			for rest := tc.in; rest != ""; {
				n := min(len(rest), size)
				if written, err := f.Write([]byte(rest[:n])); err != nil || written != n {
					t.Fatalf("write: %d %v", written, err)
				}
				rest = rest[n:]
			}
			if got := dst.String(); got != tc.want {
				t.Fatalf("chunk size %d, input %q: got %q, want %q", size, tc.in, got, tc.want)
			}
		}
	}
}

func TestSSHKeyboardFilterLimits(t *testing.T) {
	var dst bytes.Buffer
	f := &sshKeyboardFilter{dst: &dst}
	oversized := "\x1b[>" + strings.Repeat("0", 4096) + "m"
	_, _ = f.Write([]byte(oversized + "\x1b[>7"))
	if dst.String() != oversized || len(f.pending) > 32 {
		t.Fatal("unexpected output or unbounded pending sequence")
	}
	r, w := io.Pipe()
	r.Close()
	f = &sshKeyboardFilter{dst: w}
	if _, err := f.Write([]byte("\x1b[>7uhello")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("lost write error: %v", err)
	}
}

func TestSSHKeyboardFilterDisconnected(t *testing.T) {
	if os.Getenv("VPS_TEST_KEYBOARD_CHILD") == "1" {
		_, _ = os.Stdout.WriteString("\x1b[>7u\x1b[?1049h\x1b[>7uA\x1b[>7")
		os.Exit(255)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSSHKeyboardFilterDisconnected$")
	cmd.Env = append(os.Environ(), "VPS_TEST_KEYBOARD_CHILD=1")
	var output bytes.Buffer
	cmd.Stdout = &output
	err := runWithKeyboardFilter(cmd)
	if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 255 {
		t.Fatalf("expected SSH failure, got %v", err)
	}
	// No post-exit cleanup here: even missing the final reset must be safe.
	if cmd.Stdout != &output || output.String() != "\x1b[?1049hA" {
		t.Fatalf("unexpected output before reset: %q", output.String())
	}
}
