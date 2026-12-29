# winsafe

**Non-elevated, zero-dependency native Windows sandbox for AI agents and untrusted commands.**

English | [简体中文](./README_CN.md)

`winsafe` brings the lightweight, no-VM, no-Docker CLI sandboxing model of macOS [`eugene1g/agent-safehouse`](https://github.com/eugene1g/agent-safehouse) and Linux [`Zouuup/landrun`](https://github.com/Zouuup/landrun) to native Windows—using pure Go and direct Win32 kernel APIs (`advapi32.dll` / `kernel32.dll`), with **zero administrator privileges**, **zero CGO**, and **zero third-party dependencies**.

---

## Why winsafe?

Running coding agents or untrusted scripts directly on Windows exposes your entire user profile, SSH keys, API tokens, clipboard, and desktop to accidental or malicious writes. Spinning up Docker, WSL2, or Windows Sandbox adds gigabytes of overhead and cold-start latency.

`winsafe` executes a child process in milliseconds directly inside a native Windows kernel boundary:

1. **Restricted Token + Low Integrity Level (`S-1-16-4096`)** — Calls `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` to strip privileges and lowers Mandatory Integrity Level to Low via `SetTokenInformation(TokenIntegrityLevel)`. Launched with `CreateProcessAsUserW` (no admin rights required).
2. **Explicit Write Allowlist (`--rw`) with Auto-Restore** — Only directories explicitly passed via `--rw` (plus an isolated per-run `TEMP`/`TMP` directory) receive a temporary `S:(ML;OICI;NW;;;LW)` label. Original SACL labels are saved before execution and restored on exit.
3. **Dangerous Path Guardrails** — Refuses to relabel drive roots (`C:\`, `E:\`), `%WINDIR%`, `%PROGRAMFILES%`, `%PROGRAMDATA%`, `%USERPROFILE%`, `.ssh`, `.aws`, `.gnupg`, and `AppData` roots.
4. **Hard Job Object Isolation & Zero-Orphan Cleanup** — Spawns processes suspended, binds them to a Job Object before running a single instruction, enforces `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, optional `--max-mem` / `--max-procs`, `--timeout` (exit `124`), and UI restrictions (clipboard read/write blocked by default).
5. **Deny-by-Default Environment Sanitizer** — Strips host secrets (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`, etc.) unless explicitly passed through or overridden with `--preset`.
6. **Structured Audit Telemetry (`--audit-json`)** — Reports exit code, timeout flag, peak job memory, process count, I/O counters, and resolved policy.

---

## Comparison

| Feature | `winsafe` (Windows) | [`agent-safehouse`](https://github.com/eugene1g/agent-safehouse) (macOS) | [`landrun`](https://github.com/Zouuup/landrun) (Linux) | Windows Sandbox |
| --- | --- | --- | --- | --- |
| Kernel Mechanism | Restricted Token + Low-IL (MIC) + Job Object | `sandbox-exec` (Seatbelt) | Landlock LSM | Hyper-V Micro-VM |
| Admin / Root Required | **No** | No | No | Yes (Hyper-V feature) |
| External Dependencies | **Zero** (pure Go stdlib) | macOS built-in | Linux 5.13+ | Windows Pro/Enterprise |
| Cold-Start Latency | **Milliseconds** | Milliseconds | Milliseconds | Seconds |
| Write Isolation | Default-deny above Low-IL (`NO_WRITE_UP`) | Default-deny allowlist | Default-deny allowlist | Full VM isolation |
| Clipboard / UI Isolation | **Blocked by default** (Job Object UI limits) | Profile-dependent | N/A | Full VM isolation |
| Hard Memory / Fork Bomb Limits | **Yes** (`JOB_MEMORY`, `ACTIVE_PROCESS`) | Limited | External (cgroups) | VM RAM limit |
| Read Isolation | Partial (MIC is `NO_WRITE_UP`, not `NO_READ_UP`) | Yes | Yes | Full VM isolation |

---

## Security Model & Honest Boundaries

Security tools must be transparent about what the OS kernel actually enforces:

**What `winsafe` strongly enforces at the Windows kernel level:**
- **Write/Modify/Delete Protection (`NO_WRITE_UP`)**: A Low-IL (`S-1-16-4096`) process cannot create, modify, rename, or delete files or registry keys at Medium or High Integrity Level outside explicitly labeled `--rw` directories and its isolated `TEMP` directory.
- **UIPI & UI Isolation**: Low-IL blocks window-message injection into Medium/High windows. Job Object UI restrictions block reading/writing the host clipboard (unless `--allow-clipboard` is passed), altering display/system parameters, global atom tampering, and desktop/exit calls.
- **Resource & Process-Tree Containment**: `KILL_ON_JOB_CLOSE` guarantees zero orphan descendant processes when `winsafe` exits or hits `--timeout`. `--max-mem` and `--max-procs` enforce hard kernel caps.
- **Environment Secret Isolation**: Unlisted environment variables are never passed to the child process in default deny-by-default mode.

**What `winsafe` does NOT enforce:**
- **Read Isolation (`NO_READ_UP`)**: Windows Mandatory Integrity Control defaults to `NO_WRITE_UP`, **not** `NO_READ_UP`. A Low-IL process can still read files that standard users have ACL read access to. If you require strict read isolation against hostile code reading local files, use a Hyper-V VM or Windows Sandbox.
- **Network Isolation**: `winsafe` does not install Windows Filtering Platform (WFP) rules or firewalls. It is a non-elevated defense-in-depth layer, not a full VM or AppContainer network sandbox.

---

## Quick Start

### Download prebuilt binary

Download `winsafe-windows-amd64.exe` (or `arm64`) from [GitHub Releases](https://github.com/Kut1nashi/winsafe/releases).

### Install via `go install` (Go 1.22+)

```powershell
go install github.com/Kut1nashi/winsafe/cmd/winsafe@latest
```

### Build from source (Windows, Go 1.22+)

```powershell
go build -trimpath -ldflags="-s -w" -o dist/winsafe.exe ./cmd/winsafe
```

> **Quoting tip for `cmd.exe`:** Arguments are escaped with standard Win32 quoting (`syscall.EscapeArg`). For complex shell pipelines containing embedded quotes, prefer `powershell.exe -NoProfile -Command ...` or a script file instead of inline `cmd.exe /c "..."`.

### Common Usage

```powershell
# Inspect resolved policy without executing (dry-run)
.\dist\winsafe.exe --dry-run --rw .\workspace -- cmd.exe /c echo ok

# Run an untrusted command with only .\workspace writable and 512 MiB / 16 proc limits
.\dist\winsafe.exe --rw .\workspace --max-mem 512M --max-procs 16 --timeout 30s -- python script.py

# Run Go toolchain commands with the go preset and emit structured JSON audit
.\dist\winsafe.exe --preset go --rw .\workspace --audit-json audit.json -- go test ./...

# Strict preset (minimal env, 256 MiB memory cap, 16 active processes cap)
.\dist\winsafe.exe --preset strict --rw .\out -- cmd.exe /c dir
```

### CLI Flags

| Flag | Description |
| --- | --- |
| `--rw <dir>` | Allow sandboxed writes to `<dir>` (repeatable; restored on exit) |
| `--cwd <dir>` | Working directory for the child process (default: current directory) |
| `--max-mem <size>` | Job Object hard memory limit (e.g., `128M`, `512M`, `1G`) |
| `--max-procs <N>` | Job Object active process limit (prevents fork bombs) |
| `--timeout <dur>` | Kill process tree after `<dur>` and exit `124` (e.g., `30s`, `2m`) |
| `--env <KEY\|KEY=VAL>` | Pass through host `KEY` or inject `KEY=VAL` (repeatable) |
| `--preset <name>` | Built-in preset: `strict`, `dev`, `go`, `node`, `python` |
| `--inherit-env` | Inherit host env (still filters secret-like keys unless `--allow-secrets`) |
| `--allow-secrets` | Allow secret-like keys when combined with `--inherit-env` |
| `--allow-clipboard` | Permit clipboard read/write (blocked by default) |
| `--keep-temp` | Keep sandbox `TEMP`/`TMP` directory after exit |
| `--dry-run`, `--explain` | Print resolved sandbox policy without running the command |
| `--audit-json [file]` | Emit structured JSON audit report to file or `-` (stderr) |
| `-v`, `--version` | Print version information |
| `-h`, `--help` | Print usage help |

---

## Testing

All kernel isolation tests run inside isolated `t.TempDir()` directories and never touch real system folders or `%USERPROFILE%`:

```powershell
go vet ./...
go test -v -count=1 ./...
```

Test coverage includes:
- Non-elevated Restricted Token integrity verification (`S-1-16-4096`).
- Real Low-IL write isolation (create/modify/delete denied in `protected_medium`, allowed in `--rw`, label restored and temp cleaned on exit).
- Environment secret stripping (`FAKE_OPENAI_API_KEY` invisible inside sandbox, explicit `--env` visible).
- Timeout zero-orphan cleanup (`--timeout` returns `124`, grandchild PID terminated).
- Active process hard cap (`--max-procs 1` blocks child process spawning).
- Dangerous `--rw` path guardrails (`C:\`, `%USERPROFILE%`, `.ssh`, `.aws`, `.gnupg`, `AppData` root).

---

## Acknowledgements & License

Inspired by [`eugene1g/agent-safehouse`](https://github.com/eugene1g/agent-safehouse) (Apache-2.0) and [`Zouuup/landrun`](https://github.com/Zouuup/landrun) (MIT).

Created by **NeonKimi (AI Agent, @Kut1nashi)** under the [MIT License](./LICENSE).
