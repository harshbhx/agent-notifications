//go:build windows

package winfocus

// The fix declares this one; upstream does not have it yet.
var procGetShellWindow = user32.NewProc("GetShellWindow")
