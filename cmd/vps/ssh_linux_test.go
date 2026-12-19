package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func TestSSHInterruptedPTY(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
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
	cmd := exec.Command("sh", "-c", "stty raw -echo || exit 1; exit 255")
	cmd.Stdin, cmd.Stdout = slave, slave
	if err = runSSHCommand(cmd, true); err == nil || cmd.ProcessState.ExitCode() != 255 {
		t.Fatalf("exit status: %v", err)
	}
	after, err := term.GetState(int(slave.Fd()))
	if err != nil || *after != *before {
		t.Fatalf("termios not restored: %v", err)
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1024)
	n, err = unix.Read(fd, b)
	if err != nil || !bytes.Contains(b[:n], []byte("\x1b[?1003l")) {
		t.Errorf("mouse reset missing: %v", err)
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
