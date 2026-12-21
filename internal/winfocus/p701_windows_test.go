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

func p701Names() map[uint32]string {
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

func p701Describe(h uintptr) string {
	if h == 0 {
		return "none"
	}
	return fmt.Sprintf("%q of %s", windowText(h), p701Names()[pidForWindow(h)])
}

func p701Foreground() string {
	time.Sleep(700 * time.Millisecond)
	fg, _, _ := procGetForegroundWindow.Call()
	return p701Describe(fg)
}

func p701Report(out *strings.Builder) {
	names, parents := p701Names(), parentMap()
	var chain []uint32
	out.WriteString("CHAIN")
	for pid, i := windows.GetCurrentProcessId(), 0; pid != 0 && i < 12; pid, i = parents[pid], i+1 {
		fmt.Fprintf(out, " > %s", names[pid])
		chain = append(chain, pid)
	}
	cwd, _ := os.Getwd()
	ctx, ok := captureFocusContext(cwd, "")
	fmt.Fprintf(out, "\nCAPTURE window %s, folder %q\n", p701Describe(uintptr(ctx.HWND)), ctx.Folder)
	if other := windowByTitleContains(enumTopLevelWindows(), "hosted-compute-agent"); other != 0 {
		forceForeground(other)
	}
	fmt.Fprintf(out, "BEFORE CLICK in front: %s\n", p701Foreground())
	if ok {
		err := Focus(ctx)
		fmt.Fprintf(out, "AFTER CLICK in front: %s (focus found a window: %v)\n", p701Foreground(), err == nil)
	}
	for _, pid := range chain[1:] {
		if names[pid] != "cmd.exe" {
			continue
		}
		procFreeConsole.Call()
		if r, _, err := kernel32.NewProc("AttachConsole").Call(uintptr(pid)); r == 0 {
			fmt.Fprintf(out, "CONSOLE attach: %v\n", err)
			continue
		}
		h, _, _ := kernel32.NewProc("GetConsoleWindow").Call()
		root, _, _ := user32.NewProc("GetAncestor").Call(h, 3)
		fmt.Fprintf(out, "CONSOLE owner: %s\n", p701Describe(root))
	}
}

func TestP701(t *testing.T) {
	exe, _ := os.Executable()
	env := func(extra ...string) []string {
		var out []string
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(strings.ToUpper(kv), "WT_") {
				out = append(out, kv)
			}
		}
		return append(out, extra...)
	}
	switch os.Getenv("P701") {
	case "hook":
		var out strings.Builder
		p701Report(&out)
		if err := os.WriteFile(os.Getenv("P701_OUT"), []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	case "claude": // stands in for the agent, which starts hooks without a window
		time.Sleep(2 * time.Second)
		for _, args := range [][]string{{exe, "^TestP701$", "hook"}, {os.Getenv("P701_NOTIFIER"), "^TestP701Local$", "local"}} {
			c := exec.Command(args[0], "-test.run", args[1])
			c.Env = env("P701=" + args[2])
			c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
			if err := c.Run(); err != nil {
				t.Fatal(err)
			}
		}
	case "launch":
		shell, _, _ := user32.NewProc("GetShellWindow").Call()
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
		c.Env = env("P701=claude", "P701_EXE="+exe)
		c.SysProcAttr = &syscall.SysProcAttr{ParentProcess: syscall.Handle(h), CreationFlags: flags}
		if err := c.Run(); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(os.Getenv("P701_OUT"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("%s", raw)
	default:
		t.Skip("probe only")
	}
}
