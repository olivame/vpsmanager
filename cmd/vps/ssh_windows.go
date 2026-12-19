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

	guard := haveInput && haveOutput && os.Getenv("WT_SESSION") != "" && os.Getenv("VPS_SSH_KITTY") != "1"
	vt := outputMode | windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	defer func() {
		if haveOutput {
			// Never write terminal sequences into a pipe or file. Some older
			// consoles cannot enable VT processing; still restore their modes.
			if cmd.Process != nil && windows.SetConsoleMode(out, vt) == nil {
				resetSSHDisplay(stdout, cmd.ProcessState)
			}
			_ = windows.SetConsoleMode(out, outputMode)
		}
		if haveInput {
			// Restore input last: VT mouse modes can affect console input.
			_ = windows.SetConsoleMode(in, inputMode)
		}
	}()

	// Windows Terminal's Kitty keyboard support can leak key releases to
	// the next program. Do not rely on cleanup after ssh.exe has exited.
	if guard {
		// Clear leftover keyboard state from previous connections. Windows
		// Terminal 1.25 maintains up to eight entries per screen. Enable VT
		// before spawning ssh so its saved mode also covers the last bytes
		// drained from the output pipe after the child exits.
		if windows.SetConsoleMode(out, vt) == nil {
			_, _ = stdout.WriteString("\x1b[<8u")
		}
		return runWithKeyboardFilter(cmd)
	}
	return cmd.Run()
}
