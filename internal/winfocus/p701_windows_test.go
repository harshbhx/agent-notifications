//go:build windows

package winfocus

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Scratch probe for issue #701. Never merged.

var (
	pClassName     = user32.NewProc("GetClassNameW")
	pAncestor      = user32.NewProc("GetAncestor")
	pShellWindow   = user32.NewProc("GetShellWindow")
	pConsoleWindow = kernel32.NewProc("GetConsoleWindow")
	pAttach        = kernel32.NewProc("AttachConsole")
)

func exeNames() map[uint32]string {
	out := map[uint32]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		out[pe.ProcessID] = windows.UTF16ToString(pe.ExeFile[:])
	}
	return out
}

func describe(h uintptr, names map[uint32]string) string {
	if h == 0 {
		return "none"
	}
	buf := make([]uint16, 256)
	n, _, _ := pClassName.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	vis, _, _ := procIsWindowVisible.Call(h)
	pid := pidForWindow(h)
	return fmt.Sprintf("class=%q title=%q pid=%d exe=%s visible=%v", windows.UTF16ToString(buf[:n]), windowText(h), pid, names[pid], vis != 0)
}

func rootOwner(h uintptr) uintptr {
	r, _, _ := pAncestor.Call(h, 3)
	return r
}

func report(out *strings.Builder) {
	names, parents := exeNames(), parentMap()
	var chain []uint32
	out.WriteString("chain:")
	for pid, i := windows.GetCurrentProcessId(), 0; pid != 0 && i < 12; pid, i = parents[pid], i+1 {
		fmt.Fprintf(out, " %s(%d)", names[pid], pid)
		chain = append(chain, pid)
	}
	out.WriteString("\n")

	cwd, _ := os.Getwd()
	ctx, ok := captureFocusContext(cwd, "")
	fmt.Fprintf(out, "CAPTURE ok=%v ctx=%+v\n        -> %s\n", ok, ctx, describe(uintptr(ctx.HWND), names))

	own, _, _ := pConsoleWindow.Call()
	fmt.Fprintf(out, "own console window: %s\n", describe(own, names))

	cb := syscall.NewCallback(func(h uintptr, _ uintptr) uintptr {
		if d := describe(h, names); strings.Contains(d, "PseudoConsole") {
			owner, _, _ := procGetWindow.Call(h, gwOwner)
			fmt.Fprintf(out, "pseudo: %s\n        owner: %s\n        root owner: %s\n", d, describe(owner, names), describe(rootOwner(h), names))
		}
		return 1
	})
	procEnumWindows.Call(cb, 0)

	for _, pid := range chain[1:] {
		procFreeConsole.Call()
		if r, _, err := pAttach.Call(uintptr(pid)); r == 0 {
			fmt.Fprintf(out, "attach %s: %v\n", names[pid], err)
			continue
		}
		h, _, _ := pConsoleWindow.Call()
		fmt.Fprintf(out, "attach %s: %s\n        root owner: %s\n", names[pid], describe(h, names), describe(rootOwner(h), names))
	}
	procFreeConsole.Call()

	if ok {
		err := Focus(ctx)
		time.Sleep(700 * time.Millisecond)
		fg, _, _ := procGetForegroundWindow.Call()
		fmt.Fprintf(out, "CLICK err=%v\n        foreground now: %s\n", err, describe(fg, names))
	}
}

func TestP701(t *testing.T) {
	exe, _ := os.Executable()
	self := func(mode string) *exec.Cmd {
		c := exec.Command(exe, "-test.run", "^TestP701$")
		c.Env = append(os.Environ(), "P701="+mode)
		return c
	}
	switch os.Getenv("P701") {
	case "hook":
		var out strings.Builder
		report(&out)
		if err := os.WriteFile(os.Getenv("P701_OUT"), []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	case "claude": // stands in for claude.exe, which starts hooks without a window
		time.Sleep(2 * time.Second)
		c := self("hook")
		c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		if err := c.Run(); err != nil {
			t.Fatal(err)
		}
	case "launch":
		names := exeNames()
		shell, _, _ := pShellWindow.Call()
		t.Logf("shell window: %s", describe(shell, names))
		for _, w := range enumTopLevelWindows() {
			t.Logf("top-level: %s", describe(w.hwnd, names))
		}
		if shell == 0 {
			t.Fatal("no shell on this runner")
		}
		h, err := windows.OpenProcess(windows.PROCESS_CREATE_PROCESS|windows.PROCESS_DUP_HANDLE, false, pidForWindow(shell))
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		flags := uint32(windows.CREATE_NEW_CONSOLE)
		if os.Getenv("P701_KIND") == "nowindow" {
			flags = windows.CREATE_NO_WINDOW
		}
		c := exec.Command("cmd.exe", "/d", "/c", os.Getenv("P701_CMD"))
		c.Env = append(os.Environ(), "P701=claude", "P701_EXE="+exe)
		c.SysProcAttr = &syscall.SysProcAttr{ParentProcess: syscall.Handle(h), CreationFlags: flags}
		if err := c.Run(); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(os.Getenv("P701_OUT"))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("\n%s", raw)
	default:
		t.Skip("probe only")
	}
}
