package main

import "os"

// A disconnected TUI cannot turn off mouse reporting in the local terminal.
// These VT modes are independent of the local console or termios flags.
const endMouseReporting = "\x1b[?9l\x1b[?1000l\x1b[?1001l\x1b[?1002l\x1b[?1003l" +
	"\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l"

// Leave the alternate screen and restore focus, paste, cursor and text modes.
// Avoid a full terminal reset, which can erase the user's scrollback.
const endInterruptedSession = "\x1b[?1049l\x1b[?1004l\x1b[?2004l\x1b[?1l\x1b[?25h\x1b[0m"

// Called only for a terminal after an interactive SSH process has exited.
func resetSSHDisplay(stdout *os.File, state *os.ProcessState) {
	reset := endMouseReporting
	if state == nil || !state.Success() {
		reset = endInterruptedSession + reset
	}
	_, _ = stdout.WriteString(reset)
}
