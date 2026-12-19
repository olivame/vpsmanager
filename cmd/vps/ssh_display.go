package main

import "os"

// A disconnected TUI cannot turn off mouse reporting in the local terminal.
// These VT modes are independent of the local console or termios flags.
const endMouseReporting = "\x1b[?9l\x1b[?1000l\x1b[?1001l\x1b[?1002l\x1b[?1003l" +
	"\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l"

// CSI = 0 u replaces the active Kitty keyboard flags with zero. In particular,
// key releases must stop generating input before the local shell takes over.
// We cannot know how many times a remote application pushed its keyboard mode.
const resetKeyboardFlags = "\x1b[=0u"

// Turn off xterm modifyOtherKeys and restore normal cursor and keypad keys.
const endKeyboardReporting = resetKeyboardFlags + "\x1b[>4;0m\x1b[?1l\x1b>"

// Main and alternate screens have separate keyboard flags. An interrupted
// TUI can leave both enabled, so clear them on each side of the screen switch.
// Avoid a full reset, which can erase the user's scrollback.
const endInterruptedSession = resetKeyboardFlags + "\x1b[?1049l\x1b[?1004l\x1b[?2004l\x1b[?25h\x1b[0m"

// Called only for a terminal after an interactive SSH process has exited.
func resetSSHDisplay(stdout *os.File, state *os.ProcessState) {
	reset := endKeyboardReporting + endMouseReporting
	if state == nil || !state.Success() {
		reset = endInterruptedSession + reset
	}
	_, _ = stdout.WriteString(reset)
}
