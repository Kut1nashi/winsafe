//go:build windows

package token

import (
	"bytes"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/Kut1nashi/winsafe/internal/winapi"
)

func TestCreateLowIntegrityRestrictedToken(t *testing.T) {
	tok, err := CreateLowIntegrityRestrictedToken()
	if err != nil {
		t.Fatalf("CreateLowIntegrityRestrictedToken failed: %v", err)
	}
	defer winapi.CloseHandle(tok)

	sid, err := GetTokenIntegritySID(tok)
	if err != nil {
		t.Fatalf("GetTokenIntegritySID failed: %v", err)
	}
	if sid != LowIntegritySID {
		t.Fatalf("expected integrity SID %s, got %s", LowIntegritySID, sid)
	}
	t.Logf("Verified non-elevated restricted token integrity SID = %s", sid)
}

func TestStartupInfoExWSize(t *testing.T) {
	const ptrSize = unsafe.Sizeof(uintptr(0))
	siSize := unsafe.Sizeof(syscall.StartupInfo{})
	siExSize := unsafe.Sizeof(StartupInfoExW{})
	if siExSize != siSize+ptrSize {
		t.Fatalf("unexpected StartupInfoExW size: got %d, want %d (StartupInfo=%d, ptr=%d)",
			siExSize, siSize+ptrSize, siSize, ptrSize)
	}
	if ptrSize == 8 && siExSize != 112 {
		t.Fatalf("expected 64-bit StartupInfoExW size 112, got %d", siExSize)
	}
	t.Logf("Verified StartupInfoExW size = %d bytes (StartupInfo = %d bytes)", siExSize, siSize)
}

func TestCollectInheritableHandlesDedup(t *testing.T) {
	var r, w syscall.Handle
	sa := syscall.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		InheritHandle: 1,
	}
	if err := syscall.CreatePipe(&r, &w, &sa, 0); err != nil {
		t.Fatalf("CreatePipe(inheritable): %v", err)
	}
	defer winapi.CloseHandle(r)
	defer winapi.CloseHandle(w)

	var nr, nw syscall.Handle
	if err := syscall.CreatePipe(&nr, &nw, nil, 0); err != nil {
		t.Fatalf("CreatePipe(non-inheritable): %v", err)
	}
	defer winapi.CloseHandle(nr)
	defer winapi.CloseHandle(nw)

	got := collectInheritableHandles(0, syscall.InvalidHandle, w, w, nr, nw, r, r)
	if len(got) != 2 || got[0] != w || got[1] != r {
		t.Fatalf("unexpected handle list: got %v, want [%v %v]", got, w, r)
	}
}

func TestCreateSuspendedProcessHandleIsolation(t *testing.T) {
	tok, err := CreateLowIntegrityRestrictedToken()
	if err != nil {
		t.Fatalf("CreateLowIntegrityRestrictedToken: %v", err)
	}
	defer winapi.CloseHandle(tok)

	// Extra inheritable pipe NOT passed to the child.
	// If the child inherits this write end, closing extraW in the parent will NOT cause EOF
	// on extraR until the child exits. With PROC_THREAD_ATTRIBUTE_HANDLE_LIST, closing extraW
	// immediately delivers EOF while the child is still running.
	var extraR, extraW syscall.Handle
	sa := syscall.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		InheritHandle: 1,
	}
	if err := syscall.CreatePipe(&extraR, &extraW, &sa, 0); err != nil {
		t.Fatalf("CreatePipe(extra): %v", err)
	}
	extraRFile := os.NewFile(uintptr(extraR), "extraR")
	defer extraRFile.Close()

	// Dedicated stdout pipe for the child (non-inheritable parent handles; duplicated by CreateSuspendedProcess).
	var outR, outW syscall.Handle
	if err := syscall.CreatePipe(&outR, &outW, nil, 0); err != nil {
		t.Fatalf("CreatePipe(stdout): %v", err)
	}
	outRFile := os.NewFile(uintptr(outR), "outR")
	defer outRFile.Close()

	proc, err := CreateSuspendedProcess(SpawnConfig{
		Token:   tok,
		Command: "cmd.exe",
		Args:    []string{"/c", "echo ok & ping -n 3 127.0.0.1 >nul & exit /b 0"},
		Stdout:  outW,
		Stderr:  outW,
	})
	if err != nil {
		winapi.CloseHandle(extraW)
		winapi.CloseHandle(outW)
		t.Fatalf("CreateSuspendedProcess: %v", err)
	}
	// Close parent copy of child stdout write end immediately after spawn.
	winapi.CloseHandle(outW)
	defer proc.Close()

	if err := proc.Resume(); err != nil {
		winapi.CloseHandle(extraW)
		_, _, _ = winapi.ProcTerminateProcess.Call(uintptr(proc.Process), 1)
		t.Fatalf("Resume: %v", err)
	}

	// Start reading stdout in background.
	outDone := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, outRFile)
		outDone <- buf.String()
	}()

	// Close parent's extraW while the child is still alive (~2s ping).
	winapi.CloseHandle(extraW)

	// Prove extraR hits EOF immediately while child is still running.
	extraEOF := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := extraRFile.Read(b[:])
		extraEOF <- err
	}()

	select {
	case err := <-extraEOF:
		if err != io.EOF {
			t.Fatalf("expected io.EOF on extraR, got: %v", err)
		}
	case <-time.After(750 * time.Millisecond):
		_, _, _ = winapi.ProcTerminateProcess.Call(uintptr(proc.Process), 1)
		t.Fatalf("extra inheritable pipe write end leaked to child (extraR did not reach EOF while child was running)")
	}

	// Verify child is indeed still running when extraR hit EOF.
	waitStill, _, _ := winapi.ProcWaitForSingleObject.Call(uintptr(proc.Process), 0)
	if waitStill != winapi.WAIT_TIMEOUT {
		t.Fatalf("expected child to still be running when extraR hit EOF, got waitRes=%d", waitStill)
	}

	// Wait for child exit.
	r, _, e := winapi.ProcWaitForSingleObject.Call(uintptr(proc.Process), 10000)
	if r != winapi.WAIT_OBJECT_0 {
		t.Fatalf("WaitForSingleObject failed: res=%d err=%v", r, e)
	}
	var exitCode uint32
	if r1, _, e1 := winapi.ProcGetExitCodeProcess.Call(uintptr(proc.Process), uintptr(unsafe.Pointer(&exitCode))); r1 == 0 {
		t.Fatalf("GetExitCodeProcess: %v", e1)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	outStr := <-outDone
	if !strings.Contains(outStr, "ok") {
		t.Fatalf("expected child stdout to contain %q, got %q", "ok", outStr)
	}
}

func TestCreateSuspendedProcessNoStdHandles(t *testing.T) {
	tok, err := CreateLowIntegrityRestrictedToken()
	if err != nil {
		t.Fatalf("CreateLowIntegrityRestrictedToken: %v", err)
	}
	defer winapi.CloseHandle(tok)

	var extraR, extraW syscall.Handle
	sa := syscall.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		InheritHandle: 1,
	}
	if err := syscall.CreatePipe(&extraR, &extraW, &sa, 0); err != nil {
		t.Fatalf("CreatePipe(extra): %v", err)
	}
	extraRFile := os.NewFile(uintptr(extraR), "extraR")
	defer extraRFile.Close()

	proc, err := CreateSuspendedProcess(SpawnConfig{
		Token:   tok,
		Command: "cmd.exe",
		Args:    []string{"/c", "ping -n 3 127.0.0.1 >nul"},
	})
	if err != nil {
		winapi.CloseHandle(extraW)
		t.Fatalf("CreateSuspendedProcess(no stdio): %v", err)
	}
	defer proc.Close()

	if err := proc.Resume(); err != nil {
		winapi.CloseHandle(extraW)
		_, _, _ = winapi.ProcTerminateProcess.Call(uintptr(proc.Process), 1)
		t.Fatalf("Resume: %v", err)
	}

	winapi.CloseHandle(extraW)

	extraEOF := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := extraRFile.Read(b[:])
		extraEOF <- err
	}()

	select {
	case err := <-extraEOF:
		if err != io.EOF {
			t.Fatalf("expected io.EOF on extraR, got: %v", err)
		}
	case <-time.After(750 * time.Millisecond):
		_, _, _ = winapi.ProcTerminateProcess.Call(uintptr(proc.Process), 1)
		t.Fatalf("extra inheritable pipe leaked to child when stdio list was empty")
	}

	_, _, _ = winapi.ProcWaitForSingleObject.Call(uintptr(proc.Process), 10000)
}
