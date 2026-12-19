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

	defer func() {
		if cmd.Process == nil { // Start failed before ssh could change anything.
			return
		}
		if haveOutput {
			// Never write terminal sequences into a pipe or file. Some older
			// consoles cannot enable VT processing; still restore their modes.
			vt := outputMode | windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
			if windows.SetConsoleMode(out, vt) == nil {
				resetSSHDisplay(stdout, cmd.ProcessState)
			}
			_ = windows.SetConsoleMode(out, outputMode)
		}
		if haveInput {
			// Restore input last: VT mouse modes can affect console input.
			_ = windows.SetConsoleMode(in, inputMode)
		}
	}()
	return cmd.Run()
}
