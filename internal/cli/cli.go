package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Kut1nashi/winsafe/internal/job"
	"github.com/Kut1nashi/winsafe/internal/sandbox"
)

type multiFlag []string

func (m *multiFlag) add(v string) { *m = append(*m, v) }

// ParsedArgs holds CLI options separated from the target command.
type ParsedArgs struct {
	Config    sandbox.Config
	AuditJSON string
	HasAudit  bool
	ShowHelp  bool
	ShowVer   bool
}

// Parse parses winsafe flags and command arguments (format: winsafe [flags] -- <command> [args...]).
func Parse(args []string) (ParsedArgs, error) {
	var p ParsedArgs
	var rwDirs multiFlag
	var envSpecs multiFlag

	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}

		// Handle --flag=value syntax
		flagName, inlineVal, hasEq := strings.Cut(a, "=")
		nextVal := func() (string, error) {
			if hasEq {
				return inlineVal, nil
			}
			i++
			if i >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", flagName)
			}
			return args[i], nil
		}

		switch flagName {
		case "-h", "--help":
			p.ShowHelp = true
			return p, nil
		case "-v", "--version":
			p.ShowVer = true
			return p, nil
		case "--rw":
			v, err := nextVal()
			if err != nil {
				return p, err
			}
			rwDirs.add(v)
		case "--cwd":
			v, err := nextVal()
			if err != nil {
				return p, err
			}
			p.Config.Cwd = v
		case "--max-mem":
			v, err := nextVal()
			if err != nil {
				return p, err
			}
			bytes, err := job.ParseSize(v)
			if err != nil {
				return p, fmt.Errorf("invalid --max-mem: %w", err)
			}
			p.Config.MaxMemoryBytes = bytes
		case "--max-procs":
			v, err := nextVal()
			if err != nil {
				return p, err
			}
			var n uint32
			if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
				return p, fmt.Errorf("invalid --max-procs %q: %w", v, err)
			}
			p.Config.MaxProcesses = n
		case "--timeout":
			v, err := nextVal()
			if err != nil {
				return p, err
			}
			d, err := time.ParseDuration(v)
			if err != nil {
				return p, fmt.Errorf("invalid --timeout %q: %w", v, err)
			}
			if d < 0 {
				return p, fmt.Errorf("--timeout must be non-negative")
			}
			p.Config.Timeout = d
		case "--env":
			v, err := nextVal()
			if err != nil {
				return p, err
			}
			envSpecs.add(v)
		case "--preset":
			v, err := nextVal()
			if err != nil {
				return p, err
			}
			p.Config.Preset = v
		case "--inherit-env":
			p.Config.InheritEnv = true
		case "--allow-secrets":
			p.Config.AllowSecrets = true
		case "--allow-clipboard":
			p.Config.AllowClipboard = true
		case "--keep-temp":
			p.Config.KeepTemp = true
		case "--dry-run", "--explain":
			p.Config.DryRun = true
		case "--audit-json":
			p.HasAudit = true
			if hasEq {
				p.AuditJSON = inlineVal
			} else if i+1 < len(args) && args[i+1] != "--" && !strings.HasPrefix(args[i+1], "-") {
				i++
				p.AuditJSON = args[i]
			} else {
				p.AuditJSON = "-"
			}
		default:
			return p, fmt.Errorf("unknown flag: %s", flagName)
		}
		i++
	}

	p.Config.RWDirs = rwDirs
	p.Config.ExplicitEnv = envSpecs

	if i < len(args) {
		p.Config.Command = args[i]
		p.Config.Args = args[i+1:]
	}

	return p, nil
}

// Run executes the winsafe CLI and returns the desired process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	parsed, err := Parse(args)
	if err != nil {
		fmt.Fprintf(stderr, "winsafe: error: %v\n", err)
		return 2
	}
	if parsed.ShowHelp {
		PrintHelp(stdout)
		return 0
	}
	if parsed.ShowVer {
		fmt.Fprintf(stdout, "winsafe %s (windows/amd64, zero-dependency native Win32 sandbox)\n", sandbox.Version)
		return 0
	}
	if parsed.Config.Command == "" {
		fmt.Fprintln(stderr, "winsafe: error: missing command (usage: winsafe [flags] -- <command> [args...])")
		return 2
	}

	report, runErr := sandbox.Run(parsed.Config)
	if runErr != nil {
		fmt.Fprintf(stderr, "winsafe: error: %v\n", runErr)
	}

	if parsed.Config.DryRun && runErr == nil {
		printDryRun(stdout, report)
	}

	if parsed.HasAudit {
		if err := emitAuditJSON(parsed.AuditJSON, report, stderr); err != nil {
			fmt.Fprintf(stderr, "winsafe: warning: failed to write audit json: %v\n", err)
		}
	}

	if runErr != nil {
		return 1
	}

	return report.ExitCode
}

func printDryRun(w io.Writer, r sandbox.AuditReport) {
	p := r.Policy
	fmt.Fprintf(w, "winsafe %s — dry-run / policy explanation\n", r.Version)
	fmt.Fprintf(w, "  Command:         %s %s\n", p.Command, strings.Join(p.Args, " "))
	fmt.Fprintf(w, "  Working dir:     %s\n", p.Cwd)
	fmt.Fprintf(w, "  Token:           Restricted Token (DISABLE_MAX_PRIVILEGE), Integrity %s\n", p.IntegrityLevel)
	if p.Preset != "" {
		fmt.Fprintf(w, "  Preset:          %s\n", p.Preset)
	}
	if len(p.RWDirs) == 0 {
		fmt.Fprintf(w, "  Writable (--rw): (none — only sandbox TEMP dir is writable)\n")
	} else {
		fmt.Fprintf(w, "  Writable (--rw): %s\n", strings.Join(p.RWDirs, "; "))
	}
	fmt.Fprintf(w, "  Sandbox TEMP:    %s\n", p.SandboxTempDir)
	memStr := "unlimited"
	if p.MaxMemoryBytes > 0 {
		memStr = fmt.Sprintf("%d MiB (%d bytes)", p.MaxMemoryBytes>>20, p.MaxMemoryBytes)
	}
	procStr := "unlimited"
	if p.MaxProcesses > 0 {
		procStr = fmt.Sprintf("%d", p.MaxProcesses)
	}
	timeoutStr := "none"
	if p.TimeoutMs > 0 {
		timeoutStr = (time.Duration(p.TimeoutMs) * time.Millisecond).String()
	}
	fmt.Fprintf(w, "  Job limits:      KILL_ON_JOB_CLOSE=true, max-mem=%s, max-procs=%s, timeout=%s\n", memStr, procStr, timeoutStr)
	fmt.Fprintf(w, "  UI isolation:    clipboard_blocked=%t, ui_mask=0x%02x\n", p.ClipboardBlocked, p.UIRestrictions)
	fmt.Fprintf(w, "  Environment:     mode=%s, allowed=%d keys, blocked=%d (%d secret-like)\n",
		p.EnvMode, len(p.EnvAllowedKeys), p.EnvBlockedCount, p.EnvBlockedSecrets)
	fmt.Fprintf(w, "  Allowed keys:    %s\n", strings.Join(p.EnvAllowedKeys, ", "))
}

func emitAuditJSON(target string, r sandbox.AuditReport, stderr io.Writer) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if target == "" || target == "-" {
		_, err = stderr.Write(data)
		return err
	}
	return os.WriteFile(target, data, 0o600)
}

// PrintHelp prints CLI usage information.
func PrintHelp(w io.Writer) {
	fmt.Fprint(w, `winsafe — Non-elevated, zero-dependency native Windows sandbox for AI agents and untrusted commands.

Usage:
  winsafe [flags] -- <command> [args...]

Flags:
  --rw <dir>           Allow sandboxed writes to <dir> (repeatable; restored on exit)
  --cwd <dir>          Working directory for the child process (default: current directory)
  --max-mem <size>     Job Object hard memory limit (e.g., 128M, 512M, 1G)
  --max-procs <N>      Job Object active process limit (prevents fork bombs)
  --timeout <dur>      Kill process tree after <dur> and exit 124 (e.g., 30s, 2m)
  --env <KEY|KEY=VAL>  Pass through host KEY or inject KEY=VAL (repeatable)
  --preset <name>      Environment/limit preset: strict, dev, go, node, python
  --inherit-env        Inherit host env (still filters secret-like keys unless --allow-secrets)
  --allow-secrets      Allow secret-like keys when combined with --inherit-env
  --allow-clipboard    Permit clipboard read/write (blocked by default)
  --keep-temp          Keep sandbox TEMP/TMP directory after exit
  --dry-run, --explain Print resolved sandbox policy without running the command
  --audit-json [file]  Emit structured JSON audit report to file or '-' (stderr)
  -v, --version        Show version
  -h, --help           Show help
`)
}
