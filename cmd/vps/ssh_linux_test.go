package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func sshPTYOutput(t *testing.T, interactive bool, termName string, output string, exit int) string {
	t.Helper()
	t.Setenv("TERM", termName)
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer master.Close()
	fd := int(master.Fd())
	if err = unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	before, err := term.GetState(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	script := `printf '%s' "$1"; exit "$2"`
	if interactive {
		script = "stty raw -echo || exit 1; " + script
	}
	cmd := exec.Command("sh", "-c", script, "ssh", output, fmt.Sprint(exit))
	cmd.Stdin, cmd.Stdout = slave, slave
	if err = runSSHCommand(cmd, interactive); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != exit || (err != nil) != (exit != 0) {
		t.Fatalf("exit status: %v", err)
	}
	after, err := term.GetState(int(slave.Fd()))
	if err != nil || *after != *before {
		t.Fatalf("termios not restored: %v", err)
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	b := make([]byte, 1024)
	for {
		n, err = unix.Read(fd, b)
		if err == unix.EAGAIN {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		buf.Write(b[:n])
	}
	return buf.String()
}

func TestSSHInterruptedPTY(t *testing.T) {
	// Codex requests key releases on the main screen and then again on
	// the alternate screen. A disconnect prevents both matching pops.
	const start = "\x1b[>7u\x1b[?1049h\x1b[>7u\x1b[?1003h"
	got := sshPTYOutput(t, true, "xterm-256color", start, 255)
	before, after, ok := strings.Cut(got, "\x1b[?1049l")
	if !ok || !strings.HasPrefix(before, start) || !strings.Contains(before, "\x1b[=0u") {
		t.Fatalf("missing alternate-screen keyboard reset: %q", got)
	}
	for _, sequence := range []string{"\x1b[=0u", "\x1b[>4;0m", "\x1b[?1l", "\x1b[?1003l"} {
		if !strings.Contains(after, sequence) {
			t.Errorf("missing main-screen reset %q in %q", sequence, got)
		}
	}
}

func TestSSHSuccessfulPTY(t *testing.T) {
	// SSH can return success even when a remote TUI failed to clean up.
	got := sshPTYOutput(t, true, "xterm-256color", "\x1b[>7u", 0)
	if !strings.Contains(got, "\x1b[=0u") || strings.Contains(got, "\x1b[?1049l") {
		t.Fatalf("unexpected cleanup on success: %q", got)
	}
}

func TestSSHNoDisplayReset(t *testing.T) {
	if got := sshPTYOutput(t, false, "xterm-256color", "payload", 0); got != "payload" {
		t.Errorf("non-interactive command: %q", got)
	}
	if got := sshPTYOutput(t, true, "dumb", "payload", 255); got != "payload" {
		t.Errorf("dumb terminal: %q", got)
	}
}

func TestSSHRedirect(t *testing.T) {
	for _, interactive := range []bool{true, false} {
		var output bytes.Buffer
		cmd := exec.Command("printf", "payload")
		cmd.Stdout = &output
		if err := runSSHCommand(cmd, interactive); err != nil || output.String() != "payload" {
			t.Fatalf("output %q, error %v", output.String(), err)
		}
	}
}
