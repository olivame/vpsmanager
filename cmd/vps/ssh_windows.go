package main

import (
	"os"
	"os/exec"
	"os/signal"

	"golang.org/x/sys/windows"
)

func consoleMode(f *os.File) (windows.Handle, uint32, bool) {
	if f == nil {
		return 0, 0, false
	}
	h := windows.Handle(f.Fd())
	var mode uint32
	err := windows.GetConsoleMode(h, &mode)
	return h, mode, err == nil
}

func runSSHCommand(cmd *exec.Cmd, interactive bool) error {
	if !interactive {
		return cmd.Run()
	}
	stdin, _ := cmd.Stdin.(*os.File)
	stdout, _ := cmd.Stdout.(*os.File)
	in, inputMode, haveInput := consoleMode(stdin)
	out, outputMode, haveOutput := consoleMode(stdout)
	if !haveInput && !haveOutput {
		return cmd.Run()
	}

	// Windows delivers console Ctrl+C/Break to both processes. Let ssh.exe
	// handle it while we wait for it and restore the console before returning.
	if haveInput {
		interrupt := make(chan os.Signal, 1)
		signal.Notify(interrupt, os.Interrupt)
		defer signal.Stop(interrupt)
	}

	// Keep the inherited console handles and modes intact while ssh.exe runs.
	// A stdout pipe changes console detection and can break interactive TUIs.
	err := cmd.Run()
	if cmd.Process == nil {
		return err
	}
	if haveOutput {
		if haveInput && cmd.ProcessState != nil && sshDisconnected(cmd.ProcessState.ExitCode()) {
			recoverSSHConsole(stdout, out, outputMode, cmd.ProcessState)
		}
		_ = windows.SetConsoleMode(out, outputMode)
	}
	if haveInput {
		// Restore input last: VT mouse modes can affect console input.
		_ = windows.SetConsoleMode(in, inputMode)
	}
	return err
}

// OpenSSH reports connection failures as 255. Win32-OpenSSH can also
// return -1 as a DWORD (0xffffffff). Leave ordinary shell exits alone.
func sshDisconnected(code int) bool {
	return code == 255 || uint32(code) == 0xffffffff
}

const (
	wtPopKeyboard = "\x1b[<8u"
	wtLeaveScreen = "\x1b[?2026l" + wtPopKeyboard + endInterruptedSession
	wtRestoreMain = endKeyboardReporting + endMouseReporting + wtPopKeyboard
)

func recoverSSHConsole(stdout *os.File, out windows.Handle, mode uint32, state *os.ProcessState) {
	vt := mode | windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if windows.SetConsoleMode(out, vt) != nil {
		return
	}
	if os.Getenv("WT_SESSION") == "" {
		resetSSHDisplay(stdout, state)
		return
	}

	// End any interrupted synchronized update. Windows Terminal has separate
	// eight-entry Kitty stacks on the two screens. Just setting the current
	// flags to zero can leave older entries in those stacks.
	_, _ = stdout.WriteString(wtLeaveScreen)
	// Re-enable VT on the main screen and send its reset separately.
	if windows.SetConsoleMode(out, vt) == nil {
		_, _ = stdout.WriteString(wtRestoreMain)
	}
}
