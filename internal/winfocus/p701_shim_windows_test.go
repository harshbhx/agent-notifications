//go:build windows

package winfocus

// The fix adds this one; upstream does not have it yet.
func DesktopPID() uint32 {
	shell, _, _ := user32.NewProc("GetShellWindow").Call()
	return pidForWindow(shell)
}
