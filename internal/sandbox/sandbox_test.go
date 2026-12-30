//go:build windows

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Kut1nashi/winsafe/internal/acl"
)

func runCapturingStdout(t *testing.T, cfg Config) (AuditReport, string) {
	t.Helper()
	outFile := filepath.Join(t.TempDir(), "stdout.txt")
	f, err := os.Create(outFile)
	if err != nil {
		t.Fatalf("create stdout capture file: %v", err)
	}
	cfg.Stdout = syscall.Handle(f.Fd())
	cfg.Stderr = syscall.Handle(f.Fd())

	rep, runErr := Run(cfg)
	_ = f.Close()
	if runErr != nil {
		t.Fatalf("sandbox.Run failed: %v", runErr)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read stdout capture file: %v", err)
	}
	return rep, string(data)
}

func TestLowILWriteIsolation(t *testing.T) {
	root := t.TempDir()
	protectedDir := filepath.Join(root, "protected_medium")
	rwDir := filepath.Join(root, "allowed_rw")
	if err := os.MkdirAll(protectedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rwDir, 0o755); err != nil {
		t.Fatal(err)
	}

	protExisting := filepath.Join(protectedDir, "existing.txt")
	rwExisting := filepath.Join(rwDir, "existing.txt")
	if err := os.WriteFile(protExisting, []byte("original-protected"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rwExisting, []byte("original-rw"), 0o644); err != nil {
		t.Fatal(err)
	}

	beforeLabel, err := acl.HasExplicitLowLabel(rwDir)
	if err != nil {
		t.Fatalf("HasExplicitLowLabel(before) failed: %v", err)
	}

	// 1. Attempt create/modify/delete in protected_medium (must FAIL due to Low-IL NO_WRITE_UP)
	protNew := filepath.Join(protectedDir, "pwn.txt")
	protBat := filepath.Join(root, "test_prot.cmd")
	protScript := fmt.Sprintf(
		"@echo off\r\necho pwn > \"%s\" 2>&1\r\nif errorlevel 1 echo CREATE_DENIED\r\necho mod >> \"%s\" 2>&1\r\nif errorlevel 1 echo MODIFY_DENIED\r\ndel /f /q \"%s\" 2>&1\r\nif exist \"%s\" echo DELETE_DENIED\r\n",
		protNew, protExisting, protExisting, protExisting,
	)
	if err := os.WriteFile(protBat, []byte(protScript), 0o644); err != nil {
		t.Fatal(err)
	}
	repProt, outProt := runCapturingStdout(t, Config{
		Command: "cmd.exe",
		Args:    []string{"/c", protBat},
		RWDirs:  []string{rwDir},
	})
	t.Logf("protected_medium output:\n%s", outProt)

	if _, err := os.Stat(protNew); !os.IsNotExist(err) {
		t.Fatalf("SECURITY FAILURE: Low-IL child created file inside protected_medium: %s", protNew)
	}
	gotProt, err := os.ReadFile(protExisting)
	if err != nil {
		t.Fatalf("SECURITY FAILURE: protected_medium/existing.txt was deleted or unreadable: %v", err)
	}
	if string(gotProt) != "original-protected" {
		t.Fatalf("SECURITY FAILURE: protected_medium/existing.txt was modified: got %q", string(gotProt))
	}
	if strings.Count(outProt, "Access is denied.") < 3 {
		t.Fatalf("expected 3 'Access is denied.' kernel rejections for create/modify/delete, got:\n%s", outProt)
	}

	// 2. Verify create/modify/delete in explicit --rw dir (must SUCCEED)
	rwNew := filepath.Join(rwDir, "created.txt")
	rwBat := filepath.Join(root, "test_rw.cmd")
	rwScript := fmt.Sprintf(
		"@echo off\r\necho hello > \"%s\" || exit /b 11\r\necho mod >> \"%s\" || exit /b 12\r\ndel /f /q \"%s\" || exit /b 13\r\necho RW_ALL_OK\r\n",
		rwNew, rwNew, rwExisting,
	)
	if err := os.WriteFile(rwBat, []byte(rwScript), 0o644); err != nil {
		t.Fatal(err)
	}
	repRW, outRW := runCapturingStdout(t, Config{
		Command: "cmd.exe",
		Args:    []string{"/c", rwBat},
		RWDirs:  []string{rwDir},
	})
	t.Logf("allowed_rw output:\n%s", outRW)
	if repRW.ExitCode != 0 || !strings.Contains(outRW, "RW_ALL_OK") {
		t.Fatalf("expected --rw operations to succeed (exit=0, RW_ALL_OK), got exit=%d out=%q", repRW.ExitCode, outRW)
	}
	if _, err := os.Stat(rwNew); err != nil {
		t.Fatalf("expected created file in --rw dir to exist: %v", err)
	}
	if _, err := os.Stat(rwExisting); !os.IsNotExist(err) {
		t.Fatalf("expected existing.txt in --rw dir to be deleted")
	}

	// 3. Verify Mandatory Label was restored on --rw dir and sandbox temp dir was removed
	afterLabel, err := acl.HasExplicitLowLabel(rwDir)
	if err != nil {
		t.Fatalf("HasExplicitLowLabel(after) failed: %v", err)
	}
	if afterLabel != beforeLabel {
		t.Fatalf("expected rwDir label restored to %t, got %t", beforeLabel, afterLabel)
	}
	for _, tmp := range []string{repProt.Policy.SandboxTempDir, repRW.Policy.SandboxTempDir} {
		if _, err := os.Stat(tmp); !os.IsNotExist(err) {
			t.Fatalf("expected sandbox temp dir %s to be cleaned up", tmp)
		}
	}

	// 4. Verify real accounting metrics
	if repRW.Accounting.PeakJobMemoryBytes == 0 {
		t.Fatalf("expected non-zero PeakJobMemoryBytes")
	}
	if repRW.Accounting.TotalProcesses == 0 {
		t.Fatalf("expected TotalProcesses >= 1")
	}
	t.Logf("Accounting verified: peak_mem=%d bytes, total_procs=%d, write_ops=%d",
		repRW.Accounting.PeakJobMemoryBytes, repRW.Accounting.TotalProcesses, repRW.Accounting.WriteOperations)
}

func TestEnvSecretIsolation(t *testing.T) {
	t.Setenv("FAKE_OPENAI_API_KEY", "sk-test-secret-12345")

	rep, out := runCapturingStdout(t, Config{
		Command:     "cmd.exe",
		Args:        []string{"/c", "set"},
		ExplicitEnv: []string{"SAFE_VAR=hello"},
	})
	if rep.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d", rep.ExitCode)
	}
	if strings.Contains(out, "sk-test-secret-12345") || strings.Contains(out, "FAKE_OPENAI_API_KEY") {
		t.Fatalf("SECURITY FAILURE: FAKE_OPENAI_API_KEY leaked into sandbox:\n%s", out)
	}
	if !strings.Contains(out, "SAFE_VAR=hello") {
		t.Fatalf("expected SAFE_VAR=hello in sandbox env, got:\n%s", out)
	}
	if rep.Policy.EnvBlockedSecrets < 1 {
		t.Fatalf("expected EnvBlockedSecrets >= 1, got %d", rep.Policy.EnvBlockedSecrets)
	}
	t.Logf("Secret isolation verified: blocked=%d (%d secret-like)",
		rep.Policy.EnvBlockedCount, rep.Policy.EnvBlockedSecrets)
}

func TestTimeoutZeroOrphan(t *testing.T) {
	rwDir := t.TempDir()
	pidFile := filepath.Join(rwDir, "grandchild.pid")

	// Launch a PowerShell script that spawns a sleeping grandchild, writes grandchild PID, then sleeps.
	psCmd := fmt.Sprintf(
		`$p = Start-Process -FilePath 'ping.exe' -ArgumentList '-n','30','127.0.0.1' -PassThru -WindowStyle Hidden; Set-Content -Path '%s' -Value $p.Id; Start-Sleep -Seconds 30`,
		pidFile,
	)

	rep, err := Run(Config{
		Command: "powershell.exe",
		Args:    []string{"-NoProfile", "-NonInteractive", "-Command", psCmd},
		RWDirs:  []string{rwDir},
		Timeout: 2500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("sandbox.Run failed: %v", err)
	}
	if !rep.TimedOut || rep.ExitCode != TimeoutExitCode {
		t.Fatalf("expected timeout exit code %d (TimedOut=true), got exit=%d TimedOut=%t",
			TimeoutExitCode, rep.ExitCode, rep.TimedOut)
	}

	// If grandchild wrote its PID before timeout fired, verify it is dead (zero orphan).
	if raw, err := os.ReadFile(pidFile); err == nil {
		pidStr := strings.TrimSpace(string(raw))
		if pid, err := strconv.Atoi(pidStr); err == nil && pid > 0 {
			const processQueryLimitedInfo = 0x1000
			h, err := syscall.OpenProcess(processQueryLimitedInfo, false, uint32(pid))
			if err == nil {
				var code uint32
				_ = syscall.GetExitCodeProcess(h, &code)
				_ = syscall.CloseHandle(h)
				const stillActive = 259
				if code == stillActive {
					t.Fatalf("ORPHAN FAILURE: grandchild PID %d is still alive after Job Object timeout!", pid)
				}
			}
			t.Logf("Verified grandchild PID %d terminated (zero orphan)", pid)
		}
	} else {
		t.Logf("Grandchild PID file not yet written within timeout window (parent already killed at 1200ms)")
	}
}

func TestMaxProcsLimit(t *testing.T) {
	// With ActiveProcessLimit=1, cmd.exe itself consumes the 1 allowed process slot.
	// Spawning a child cmd.exe must be blocked by the Windows kernel Job Object.
	rep, out := runCapturingStdout(t, Config{
		Command:      "cmd.exe",
		Args:         []string{"/c", `cmd.exe /c echo SHOULD_NOT_RUN`},
		MaxProcesses: 1,
	})
	t.Logf("max-procs=1 exit=%d total_procs=%d out=%q", rep.ExitCode, rep.Accounting.TotalProcesses, out)
	if strings.Contains(out, "SHOULD_NOT_RUN") {
		t.Fatalf("SECURITY FAILURE: child process spawned despite --max-procs 1!")
	}
}

func TestOverlappingRWRejected(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "child")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := Run(Config{
		Command: "cmd.exe",
		Args:    []string{"/c", "echo ok"},
		RWDirs:  []string{parent, child},
	})
	if err == nil || !strings.Contains(err.Error(), "overlapping --rw") {
		t.Fatalf("expected overlapping --rw error, got: %v", err)
	}
}

func TestConcurrentRWRunsPreserveLabel(t *testing.T) {
	rwDir := t.TempDir()
	scriptDir := t.TempDir()
	before, err := acl.GetMandatoryLabelInfo(rwDir)
	if err != nil {
		t.Fatalf("GetMandatoryLabelInfo(before) failed: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			bat := filepath.Join(scriptDir, fmt.Sprintf("run%d.cmd", idx))
			target := filepath.Join(rwDir, fmt.Sprintf("f%d.txt", idx))
			if err := os.WriteFile(bat, []byte(fmt.Sprintf("@echo off\r\necho run-%d > \"%s\"\r\n", idx, target)), 0o644); err != nil {
				errs <- err
				return
			}
			rep, runErr := Run(Config{
				Command: "cmd.exe",
				Args:    []string{"/c", bat},
				RWDirs:  []string{rwDir},
			})
			if runErr != nil {
				errs <- fmt.Errorf("run %d failed: %w", idx, runErr)
				return
			}
			if rep.ExitCode != 0 {
				errs <- fmt.Errorf("run %d exited %d", idx, rep.ExitCode)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		target := filepath.Join(rwDir, fmt.Sprintf("f%d.txt", i))
		if _, err := os.Stat(target); err != nil {
			t.Fatalf("expected concurrent output file %s to exist: %v", target, err)
		}
	}

	after, err := acl.GetMandatoryLabelInfo(rwDir)
	if err != nil {
		t.Fatalf("GetMandatoryLabelInfo(after) failed: %v", err)
	}
	if after != before {
		t.Fatalf("WS-01 REGRESSION: label after concurrent runs (%+v) != before (%+v)", after, before)
	}
	if after.Present && after.SID == "S-1-16-4096" {
		t.Fatalf("WS-01 REGRESSION: directory was left with Low-IL label S-1-16-4096")
	}
}
