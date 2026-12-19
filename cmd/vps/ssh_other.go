//go:build !windows

package main

import (
	"os"
	"os/exec"

	"golang.org/x/term"
)

func runSSHCommand(cmd *exec.Cmd, interactive bool) error {
	if !interactive {
		return cmd.Run()
	}
	// OpenSSH normally restores termios. Save the user's actual settings in
	// case it is killed while local echo or canonical input is disabled.
	if in, ok := cmd.Stdin.(*os.File); ok && in != nil {
		fd := int(in.Fd())
		if before, err := term.GetState(fd); err == nil {
			defer func() {
				if cmd.Process != nil {
					_ = term.Restore(fd, before)
				}
			}()
		}
	}
	if out, ok := cmd.Stdout.(*os.File); ok && out != nil &&
		term.IsTerminal(int(out.Fd())) && os.Getenv("TERM") != "dumb" {
		defer func() {
			if cmd.Process != nil {
				resetSSHDisplay(out, cmd.ProcessState)
			}
		}()
	}
	return cmd.Run()
}
