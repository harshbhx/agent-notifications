//go:build windows

package winfocus

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestFocusHandlerExecutablePrefersSibling(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "claude-notifications-windows-amd64.exe")
	sibling := filepath.Join(dir, "claude-notifications-windows-amd64-focus.exe")

	if err := os.WriteFile(sibling, []byte("stub"), 0o644); err != nil {
		t.Fatalf("write sibling: %v", err)
	}

	if got := focusHandlerExecutable(exe); got != sibling {
		t.Errorf("focusHandlerExecutable(%q) = %q, want %q", exe, got, sibling)
	}
}

func TestFocusHandlerExecutableFallsBackWhenSiblingMissing(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "claude-notifications-windows-amd64.exe")

	if got := focusHandlerExecutable(exe); got != exe {
		t.Errorf("focusHandlerExecutable(%q) = %q, want %q (fallback to self)", exe, got, exe)
	}
}

func TestWindowForPIDPrefersFolderMatchOverForegroundHint(t *testing.T) {
	// Two windows share one PID (e.g. Windows Terminal's shared "monarch"
	// process hosting one window per project). The foreground hint points at
	// the wrong project's window; the folder-title match must win anyway.
	const sharedPID = 42
	list := []winInfo{
		{hwnd: 1, pid: sharedPID, title: "project-b - Windows Terminal"},
		{hwnd: 2, pid: sharedPID, title: "project-a - Windows Terminal"},
	}

	got := windowForPID(list, sharedPID, "project-a", 1 /* fg hint wrongly points at window 1 */)
	if got != 2 {
		t.Errorf("windowForPID = %d, want 2 (folder match should beat the foreground hint)", got)
	}
}

func TestWindowForPIDFallsBackToHintWhenNoFolderMatch(t *testing.T) {
	const pid = 7
	list := []winInfo{
		{hwnd: 10, pid: pid, title: "unrelated title"},
		{hwnd: 11, pid: pid, title: "also unrelated"},
	}

	got := windowForPID(list, pid, "project-a", 11)
	if got != 11 {
		t.Errorf("windowForPID = %d, want 11 (hint) when no window title matches the folder", got)
	}
}

func TestWindowForPIDFallsBackToFirstTitledWindow(t *testing.T) {
	const pid = 9
	list := []winInfo{
		{hwnd: 20, pid: pid, title: ""},
		{hwnd: 21, pid: pid, title: "some title"},
	}

	got := windowForPID(list, pid, "", 0)
	if got != 21 {
		t.Errorf("windowForPID = %d, want 21 (first titled window)", got)
	}
}

func TestHostWindow(t *testing.T) {
	const (
		hwnd, owner   = 1, 2
		pid, shellPID = 10, 20
	)
	tests := []struct {
		name  string
		owner uintptr
		class string
		pid   uint32
		want  uintptr
	}{
		{"terminal window", 0, "CASCADIA_HOSTING_WINDOW_CLASS", pid, hwnd},
		{"dialog", owner, "#32770", pid, 0},
		{"desktop", 0, "Progman", shellPID, 0},
		{"pseudo console", owner, pseudoConsoleClass, pid, owner},
		{"pseudo console without a terminal window", 0, pseudoConsoleClass, pid, 0},
	}
	for _, tt := range tests {
		if got := hostWindow(hwnd, tt.owner, tt.class, tt.pid, shellPID); got != tt.want {
			t.Errorf("%s: hostWindow = %d, want %d", tt.name, got, tt.want)
		}
	}
}

// A session started from Explorer has the process that owns the desktop as an
// ancestor. The child below has no window of its own, so nothing should be
// captured for it.
func TestCaptureFocusContextIgnoresExplorer(t *testing.T) {
	const childEnv = "WINFOCUS_TEST_EXPLORER_CHILD"
	if os.Getenv(childEnv) != "" {
		if ctx, _ := CaptureFocusContext(`C:\src\project-a`); ctx.HWND != 0 {
			t.Fatalf("captured %+v, want no window", ctx)
		}
		return
	}

	shell, _, _ := procGetShellWindow.Call()
	if shell == 0 {
		t.Skip("no Explorer desktop in this session")
	}
	explorer, err := windows.OpenProcess(windows.PROCESS_CREATE_PROCESS|windows.PROCESS_DUP_HANDLE, false, pidForWindow(shell))
	if err != nil {
		t.Skipf("cannot start a child of Explorer: %v", err)
	}
	defer windows.CloseHandle(explorer)

	cmd := exec.Command(os.Args[0], "-test.run=^TestCaptureFocusContextIgnoresExplorer$")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{ParentProcess: syscall.Handle(explorer), CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
