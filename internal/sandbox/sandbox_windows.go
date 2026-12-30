//go:build windows

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/Kut1nashi/winsafe/internal/acl"
	"github.com/Kut1nashi/winsafe/internal/envclean"
	"github.com/Kut1nashi/winsafe/internal/job"
	"github.com/Kut1nashi/winsafe/internal/token"
	"github.com/Kut1nashi/winsafe/internal/winapi"
)

const (
	TimeoutExitCode   = 124
	InterruptExitCode = 130
)

// Config describes a single sandbox execution request.
type Config struct {
	Command        string
	Args           []string
	Cwd            string
	RWDirs         []string
	MaxMemoryBytes uint64
	MaxProcesses   uint32
	Timeout        time.Duration
	ExplicitEnv    []string
	Preset         string
	InheritEnv     bool
	AllowSecrets   bool
	AllowClipboard bool
	KeepTemp       bool
	DryRun         bool
	Stdin          syscall.Handle
	Stdout         syscall.Handle
	Stderr         syscall.Handle
}

// PolicySummary captures the resolved security policy for --dry-run and --audit-json.
type PolicySummary struct {
	IntegrityLevel     string   `json:"integrity_level"`
	RestrictedToken    bool     `json:"restricted_token"`
	PrivilegesStripped bool     `json:"privileges_stripped"`
	Preset             string   `json:"preset,omitempty"`
	Cwd                string   `json:"cwd"`
	RWDirs             []string `json:"rw_dirs"`
	SandboxTempDir     string   `json:"sandbox_temp_dir"`
	MaxMemoryBytes     uint64   `json:"max_memory_bytes"`
	MaxProcesses       uint32   `json:"max_processes"`
	TimeoutMs          int64    `json:"timeout_ms"`
	KillOnJobClose     bool     `json:"kill_on_job_close"`
	ClipboardBlocked   bool     `json:"clipboard_blocked"`
	UIRestrictions     uint32   `json:"ui_restrictions_mask"`
	EnvMode            string   `json:"env_mode"`
	EnvAllowedKeys     []string `json:"env_allowed_keys"`
	EnvBlockedCount    int      `json:"env_blocked_count"`
	EnvBlockedSecrets  int      `json:"env_blocked_secrets"`
	Command            string   `json:"command"`
	Args               []string `json:"args"`
}

// AuditReport is the structured result returned by Run and emitted by --audit-json.
type AuditReport struct {
	Version       string         `json:"version"`
	DryRun        bool           `json:"dry_run"`
	StartedAt     time.Time      `json:"started_at"`
	DurationMs    int64          `json:"duration_ms"`
	ExitCode      int            `json:"exit_code"`
	TimedOut      bool           `json:"timed_out"`
	PID           uint32         `json:"pid,omitempty"`
	RestoreErrors []string       `json:"restore_errors,omitempty"`
	Policy        PolicySummary  `json:"policy"`
	Accounting    job.Accounting `json:"accounting"`
}

// Version is injected at build time or kept as default.
var Version = "0.1.1"

// Plan validates all parameters and resolves the full sandbox policy without touching ACLs or spawning processes.
func Plan(cfg Config, tempDir string) (PolicySummary, []string, error) {
	if cfg.Command == "" {
		return PolicySummary{}, nil, fmt.Errorf("missing command")
	}

	presetDefaults, ok := envclean.LookupPreset(cfg.Preset)
	if !ok {
		return PolicySummary{}, nil, fmt.Errorf("unknown preset %q (valid: strict, dev, go, node, python)", cfg.Preset)
	}

	maxMem := cfg.MaxMemoryBytes
	if maxMem == 0 && presetDefaults.MaxMemBytes > 0 {
		maxMem = presetDefaults.MaxMemBytes
	}
	maxProcs := cfg.MaxProcesses
	if maxProcs == 0 && presetDefaults.MaxProcesses > 0 {
		maxProcs = presetDefaults.MaxProcesses
	}

	cwd := cfg.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return PolicySummary{}, nil, fmt.Errorf("getwd: %w", err)
		}
	}
	cwd, err := filepath.Abs(cwd)
	if err != nil {
		return PolicySummary{}, nil, fmt.Errorf("resolve cwd %q: %w", cfg.Cwd, err)
	}

	seen := make(map[string]bool)
	rwDirs := make([]string, 0, len(cfg.RWDirs))
	for _, d := range cfg.RWDirs {
		valid, err := acl.ValidateAllowedDir(d)
		if err != nil {
			return PolicySummary{}, nil, err
		}
		key := acl.CanonicalLockKey(valid)
		if !seen[key] {
			seen[key] = true
			rwDirs = append(rwDirs, valid)
		}
	}
	if err := acl.CheckNoOverlap(rwDirs); err != nil {
		return PolicySummary{}, nil, err
	}
	sort.Slice(rwDirs, func(i, j int) bool {
		return acl.CanonicalLockKey(rwDirs[i]) < acl.CanonicalLockKey(rwDirs[j])
	})

	envRes, err := envclean.Build(os.Environ(), envclean.Options{
		Preset:       cfg.Preset,
		ExplicitEnv:  cfg.ExplicitEnv,
		InheritEnv:   cfg.InheritEnv,
		AllowSecrets: cfg.AllowSecrets,
		TempDir:      tempDir,
	})
	if err != nil {
		return PolicySummary{}, nil, err
	}

	uiMask := uint32(job.DefaultUIRestrictions)
	if cfg.AllowClipboard {
		uiMask &^= 0x00000002 | 0x00000004
	}

	envMode := "deny-by-default"
	if cfg.InheritEnv {
		if cfg.AllowSecrets {
			envMode = "inherit-all"
		} else {
			envMode = "inherit-filtered"
		}
	}

	policy := PolicySummary{
		IntegrityLevel:     token.LowIntegritySID + " (Low)",
		RestrictedToken:    true,
		PrivilegesStripped: true,
		Preset:             cfg.Preset,
		Cwd:                cwd,
		RWDirs:             rwDirs,
		SandboxTempDir:     tempDir,
		MaxMemoryBytes:     maxMem,
		MaxProcesses:       maxProcs,
		TimeoutMs:          cfg.Timeout.Milliseconds(),
		KillOnJobClose:     true,
		ClipboardBlocked:   !cfg.AllowClipboard,
		UIRestrictions:     uiMask,
		EnvMode:            envMode,
		EnvAllowedKeys:     envRes.AllowedKeys,
		EnvBlockedCount:    envRes.BlockedCount,
		EnvBlockedSecrets:  envRes.BlockedSecretCount,
		Command:            cfg.Command,
		Args:               cfg.Args,
	}

	return policy, envRes.Env, nil
}

// Run executes the configured command inside a Low-IL Restricted Token + Job Object sandbox.
func Run(cfg Config) (report AuditReport, retErr error) {
	started := time.Now()
	report = AuditReport{
		Version:   Version,
		DryRun:    cfg.DryRun,
		StartedAt: started.UTC(),
	}
	defer func() {
		report.DurationMs = time.Since(started).Milliseconds()
	}()

	if cfg.DryRun {
		policy, _, err := Plan(cfg, filepath.Join(os.TempDir(), "winsafe-tmp-<auto>"))
		if err != nil {
			return report, err
		}
		report.Policy = policy
		return report, nil
	}

	// Register OS interrupt handling BEFORE acquiring locks or modifying any ACL.
	// Because defers execute LIFO, signal.Stop runs strictly AFTER ACL restoration and lock release.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	// Create dedicated sandbox temp dir
	tempDir, err := os.MkdirTemp("", "winsafe-tmp-*")
	if err != nil {
		return report, fmt.Errorf("create sandbox temp dir: %w", err)
	}
	if !cfg.KeepTemp {
		defer os.RemoveAll(tempDir)
	}

	policy, envSlice, err := Plan(cfg, tempDir)
	if err != nil {
		return report, err
	}
	report.Policy = policy

	// Sort all label targets canonically and acquire cross-process named mutexes before any ACL change.
	labelTargets := make([]string, 0, len(policy.RWDirs)+1)
	labelTargets = append(labelTargets, tempDir)
	labelTargets = append(labelTargets, policy.RWDirs...)
	sort.Slice(labelTargets, func(i, j int) bool {
		return acl.CanonicalLockKey(labelTargets[i]) < acl.CanonicalLockKey(labelTargets[j])
	})

	locks, err := acl.AcquirePathLocks(labelTargets)
	if err != nil {
		return report, err
	}
	defer acl.ReleasePathLocks(locks)

	// Apply Low-IL Mandatory Label to sandbox temp dir and all --rw directories, restoring on exit.
	// Restore runs BEFORE ReleasePathLocks (LIFO defer order) and aggregates all errors without skipping remaining paths.
	var savedLabels []*acl.SavedLabel
	restoreAll := func() {
		var restoreErrs []error
		for i := len(savedLabels) - 1; i >= 0; i-- {
			if rErr := savedLabels[i].Restore(); rErr != nil {
				report.RestoreErrors = append(report.RestoreErrors, rErr.Error())
				restoreErrs = append(restoreErrs, rErr)
			}
		}
		if len(restoreErrs) > 0 {
			combined := fmt.Errorf("ACL restore failed: %w", errors.Join(restoreErrs...))
			if retErr != nil {
				retErr = errors.Join(retErr, combined)
			} else {
				retErr = combined
			}
		}
	}
	defer restoreAll()

	for _, dir := range labelTargets {
		saved, err := acl.ApplyLowMandatoryLabel(dir)
		if err != nil {
			return report, err
		}
		savedLabels = append(savedLabels, saved)
	}

	// Build non-elevated Restricted Low-IL primary token
	tok, err := token.CreateLowIntegrityRestrictedToken()
	if err != nil {
		return report, err
	}
	defer winapi.CloseHandle(tok)

	// Create Job Object with KILL_ON_JOB_CLOSE, optional limits, and UI restrictions
	jobObj, err := job.Create(job.Options{
		MaxMemoryBytes: policy.MaxMemoryBytes,
		MaxProcesses:   policy.MaxProcesses,
		AllowClipboard: cfg.AllowClipboard,
	})
	if err != nil {
		return report, err
	}
	defer jobObj.Close()

	stdin := cfg.Stdin
	stdout := cfg.Stdout
	stderr := cfg.Stderr
	if stdin == 0 {
		stdin = syscall.Stdin
	}
	if stdout == 0 {
		stdout = syscall.Stdout
	}
	if stderr == 0 {
		stderr = syscall.Stderr
	}

	// Spawn suspended, bind to Job Object, then resume
	proc, err := token.CreateSuspendedProcess(token.SpawnConfig{
		Token:   tok,
		Command: cfg.Command,
		Args:    cfg.Args,
		Cwd:     policy.Cwd,
		Env:     envSlice,
		Stdin:   stdin,
		Stdout:  stdout,
		Stderr:  stderr,
	})
	if err != nil {
		return report, err
	}
	defer proc.Close()
	report.PID = proc.PID

	if err := jobObj.AssignProcess(proc.Process); err != nil {
		_, _, _ = winapi.ProcTerminateProcess.Call(uintptr(proc.Process), 1)
		return report, err
	}

	if err := proc.Resume(); err != nil {
		if tErr := jobObj.Terminate(1); tErr != nil {
			return report, errors.Join(err, fmt.Errorf("terminate job after resume failure: %w", tErr))
		}
		return report, err
	}
	proc.CloseThread()

	// Transfer process handle ownership exclusively to the waiter goroutine so it is never
	// closed prematurely while WaitForSingleObject is still active (WS-04).
	type waitOutcome struct {
		res      uintptr
		err      error
		exitCode uint32
		exitErr  error
	}
	waitCh := make(chan waitOutcome, 1)
	procHandle := proc.Process
	proc.Process = 0
	go func() {
		defer winapi.CloseHandle(procHandle)
		r, _, e := winapi.ProcWaitForSingleObject.Call(uintptr(procHandle), uintptr(winapi.INFINITE))
		out := waitOutcome{res: r, err: e}
		if r == winapi.WAIT_OBJECT_0 {
			var code uint32
			r1, _, e1 := winapi.ProcGetExitCodeProcess.Call(uintptr(procHandle), uintptr(unsafeUint32Ptr(&code)))
			if r1 == 0 {
				out.exitErr = fmt.Errorf("GetExitCodeProcess: %w", e1)
			} else {
				out.exitCode = code
			}
		}
		waitCh <- out
	}()

	var timeoutCh <-chan time.Time
	var timer *time.Timer
	if cfg.Timeout > 0 {
		timer = time.NewTimer(cfg.Timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}

	var cleanupErr error
	select {
	case out := <-waitCh:
		if out.res == winapi.WAIT_OBJECT_0 {
			if out.exitErr != nil {
				return report, out.exitErr
			}
			report.ExitCode = int(out.exitCode)
		} else {
			if tErr := jobObj.Terminate(1); tErr != nil {
				return report, fmt.Errorf("WaitForSingleObject failed (res=%d): %w (terminate job failed: %v)", out.res, out.err, tErr)
			}
			return report, fmt.Errorf("WaitForSingleObject failed (res=%d): %w", out.res, out.err)
		}
	case <-timeoutCh:
		report.TimedOut = true
		report.ExitCode = TimeoutExitCode
		if tErr := jobObj.Terminate(TimeoutExitCode); tErr != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("TerminateJobObject(timeout): %w", tErr))
		}
		// Wait briefly for kernel teardown so accounting settles; the waiter goroutine still owns procHandle.
		select {
		case <-waitCh:
		case <-time.After(5 * time.Second):
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("incomplete cleanup: process handle wait did not finish within 5s after timeout"))
		}
	case <-sigCh:
		report.ExitCode = InterruptExitCode
		if tErr := jobObj.Terminate(InterruptExitCode); tErr != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("TerminateJobObject(interrupt): %w", tErr))
		}
		select {
		case <-waitCh:
		case <-time.After(5 * time.Second):
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("incomplete cleanup: process handle wait did not finish within 5s after interrupt"))
		}
	}

	// Query Job Object accounting before closing it
	if acc, err := jobObj.QueryAccounting(); err == nil {
		report.Accounting = acc
	}

	return report, cleanupErr
}
