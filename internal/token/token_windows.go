//go:build windows

package token

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Kut1nashi/winsafe/internal/winapi"
)

const (
	// Token access rights
	tokenAssignPrimary = 0x0001
	tokenDuplicate     = 0x0002
	tokenQuery         = 0x0008
	tokenAdjustDefault = 0x0080

	// CreateRestrictedToken flags
	disableMaxPrivilege = 0x0001

	// Token information classes
	tokenIntegrityLevel = 25

	// Integrity SID attributes and values
	seGroupIntegrity = 0x00000020
	LowIntegritySID  = "S-1-16-4096"

	// Process creation flags
	createSuspended          = 0x00000004
	createNewProcessGroup    = 0x00000200
	createUnicodeEnvironment = 0x00000400

	// StartupInfo flags
	startfUseStdHandles = 0x00000100
)

type sidAndAttributes struct {
	Sid        uintptr
	Attributes uint32
	_          uint32 // 64-bit alignment padding
}

type tokenMandatoryLabel struct {
	Label sidAndAttributes
}

// StartupInfoExW matches Win32 STARTUPINFOEXW (112 bytes on 64-bit Windows).
type StartupInfoExW struct {
	StartupInfo   syscall.StartupInfo
	AttributeList unsafe.Pointer
}

// CreateLowIntegrityRestrictedToken derives a non-elevated restricted primary token
// from the current process token, strips all privileges via DISABLE_MAX_PRIVILEGE,
// and lowers its Mandatory Integrity Level to Low (S-1-16-4096).
// Caller must close the returned handle via winapi.CloseHandle.
func CreateLowIntegrityRestrictedToken() (syscall.Handle, error) {
	var curToken syscall.Handle
	desired := uintptr(tokenDuplicate | tokenAssignPrimary | tokenQuery | tokenAdjustDefault)
	r1, _, e1 := winapi.ProcOpenProcessToken.Call(
		winapi.GetCurrentProcess(),
		desired,
		uintptr(unsafe.Pointer(&curToken)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("OpenProcessToken: %w", e1)
	}
	defer winapi.CloseHandle(curToken)

	var restricted syscall.Handle
	r1, _, e1 = winapi.ProcCreateRestrictedToken.Call(
		uintptr(curToken),
		uintptr(disableMaxPrivilege),
		0, 0, // disable SIDs
		0, 0, // delete privileges (DISABLE_MAX_PRIVILEGE removes all except SeChangeNotifyPrivilege)
		0, 0, // restricting SIDs
		uintptr(unsafe.Pointer(&restricted)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e1)
	}

	sidStr, err := syscall.UTF16PtrFromString(LowIntegritySID)
	if err != nil {
		winapi.CloseHandle(restricted)
		return 0, err
	}

	var lowSid uintptr
	r1, _, e1 = winapi.ProcConvertStringSidToSidW.Call(
		uintptr(unsafe.Pointer(sidStr)),
		uintptr(unsafe.Pointer(&lowSid)),
	)
	if r1 == 0 {
		winapi.CloseHandle(restricted)
		return 0, fmt.Errorf("ConvertStringSidToSidW(%s): %w", LowIntegritySID, e1)
	}
	defer winapi.LocalFree(lowSid)

	sidLen, _, _ := winapi.ProcGetLengthSid.Call(lowSid)
	if sidLen == 0 {
		winapi.CloseHandle(restricted)
		return 0, fmt.Errorf("GetLengthSid returned 0")
	}

	tml := tokenMandatoryLabel{
		Label: sidAndAttributes{
			Sid:        lowSid,
			Attributes: seGroupIntegrity,
		},
	}
	totalLen := uintptr(unsafe.Sizeof(tml)) + sidLen
	r1, _, e1 = winapi.ProcSetTokenInformation.Call(
		uintptr(restricted),
		uintptr(tokenIntegrityLevel),
		uintptr(unsafe.Pointer(&tml)),
		totalLen,
	)
	runtime.KeepAlive(&tml)
	if r1 == 0 {
		winapi.CloseHandle(restricted)
		return 0, fmt.Errorf("SetTokenInformation(TokenIntegrityLevel): %w", e1)
	}

	return restricted, nil
}

// GetTokenIntegritySID queries the integrity level SID string of a token handle.
func GetTokenIntegritySID(tok syscall.Handle) (string, error) {
	var needed uint32
	winapi.ProcGetTokenInformation.Call(
		uintptr(tok),
		uintptr(tokenIntegrityLevel),
		0,
		0,
		uintptr(unsafe.Pointer(&needed)),
	)
	if needed == 0 {
		return "", fmt.Errorf("GetTokenInformation size query returned 0")
	}
	buf := make([]byte, needed)
	r1, _, e1 := winapi.ProcGetTokenInformation.Call(
		uintptr(tok),
		uintptr(tokenIntegrityLevel),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("GetTokenInformation(TokenIntegrityLevel): %w", e1)
	}

	tml := (*tokenMandatoryLabel)(unsafe.Pointer(&buf[0]))
	var strPtr *uint16
	r1, _, e1 = winapi.ProcConvertSidToStringSidW.Call(
		tml.Label.Sid,
		uintptr(unsafe.Pointer(&strPtr)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("ConvertSidToStringSidW: %w", e1)
	}
	defer winapi.LocalFree(uintptr(unsafe.Pointer(strPtr)))
	return winapi.CopyUTF16String(strPtr), nil
}

// SpawnConfig specifies how to launch a suspended child process with a restricted token.
type SpawnConfig struct {
	Token   syscall.Handle
	Command string
	Args    []string
	Cwd     string
	Env     []string
	Stdin   syscall.Handle
	Stdout  syscall.Handle
	Stderr  syscall.Handle
}

// SpawnedProcess holds the handles of a freshly created suspended child process.
type SpawnedProcess struct {
	Process syscall.Handle
	Thread  syscall.Handle
	PID     uint32
}

// CreateSuspendedProcess launches a child process under cfg.Token in suspended state
// so it can be attached to a Job Object before executing a single instruction.
func CreateSuspendedProcess(cfg SpawnConfig) (*SpawnedProcess, error) {
	if cfg.Command == "" {
		return nil, fmt.Errorf("empty command")
	}

	cmdLineStr := buildCommandLine(cfg.Command, cfg.Args)
	cmdLinePtr, err := syscall.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		return nil, err
	}

	cwdPtr, err := winapi.UTF16PtrFromStringOrNil(cfg.Cwd)
	if err != nil {
		return nil, err
	}

	var envBlock []uint16
	if cfg.Env != nil {
		envBlock = buildEnvBlock(cfg.Env)
	}

	// Duplicate stdio handles as inheritable temporary handles so we never mutate parent handle flags.
	var dupHandles []syscall.Handle
	defer func() {
		for _, h := range dupHandles {
			winapi.CloseHandle(h)
		}
	}()

	dupStd := func(src syscall.Handle) (syscall.Handle, error) {
		if src == 0 || src == syscall.InvalidHandle {
			return 0, nil
		}
		var dst syscall.Handle
		cur := winapi.GetCurrentProcess()
		r1, _, e1 := winapi.ProcDuplicateHandle.Call(
			cur,
			uintptr(src),
			cur,
			uintptr(unsafe.Pointer(&dst)),
			0,
			1, // bInheritHandle = TRUE
			winapi.DUPLICATE_SAME_ACCESS,
		)
		if r1 == 0 {
			return 0, fmt.Errorf("DuplicateHandle stdio: %w", e1)
		}
		dupHandles = append(dupHandles, dst)
		return dst, nil
	}

	hIn, err := dupStd(cfg.Stdin)
	if err != nil {
		return nil, err
	}
	hOut, err := dupStd(cfg.Stdout)
	if err != nil {
		return nil, err
	}
	hErr, err := dupStd(cfg.Stderr)
	if err != nil {
		return nil, err
	}

	handleList := collectInheritableHandles(hIn, hOut, hErr)

	var siEx StartupInfoExW
	if hIn != 0 || hOut != 0 || hErr != 0 {
		siEx.StartupInfo.Flags = startfUseStdHandles
		siEx.StartupInfo.StdInput = hIn
		siEx.StartupInfo.StdOutput = hOut
		siEx.StartupInfo.StdErr = hErr
	}

	var pi syscall.ProcessInformation
	flags := uintptr(createSuspended | createNewProcessGroup | createUnicodeEnvironment)
	var inheritHandles uintptr
	var attrBuf []byte

	if len(handleList) > 0 {
		inheritHandles = 1
		flags |= winapi.EXTENDED_STARTUPINFO_PRESENT
		siEx.StartupInfo.Cb = uint32(unsafe.Sizeof(siEx))

		var attrSize uintptr
		winapi.ProcInitializeProcThreadAttributeList.Call(
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&attrSize)),
		)
		if attrSize == 0 {
			return nil, fmt.Errorf("InitializeProcThreadAttributeList size query returned 0")
		}
		attrBuf = make([]byte, attrSize)
		attrList := uintptr(unsafe.Pointer(&attrBuf[0]))
		r1, _, e1 := winapi.ProcInitializeProcThreadAttributeList.Call(
			attrList,
			1,
			0,
			uintptr(unsafe.Pointer(&attrSize)),
		)
		if r1 == 0 {
			return nil, fmt.Errorf("InitializeProcThreadAttributeList: %w", e1)
		}
		defer winapi.ProcDeleteProcThreadAttributeList.Call(attrList)

		r1, _, e1 = winapi.ProcUpdateProcThreadAttribute.Call(
			attrList,
			0,
			winapi.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
			uintptr(unsafe.Pointer(&handleList[0])),
			uintptr(len(handleList))*unsafe.Sizeof(handleList[0]),
			0,
			0,
		)
		if r1 == 0 {
			return nil, fmt.Errorf("UpdateProcThreadAttribute(HANDLE_LIST): %w", e1)
		}
		siEx.AttributeList = unsafe.Pointer(&attrBuf[0])
	} else {
		inheritHandles = 0
		siEx.StartupInfo.Cb = uint32(unsafe.Sizeof(siEx.StartupInfo))
	}

	var envArg uintptr
	if len(envBlock) > 0 {
		envArg = uintptr(unsafe.Pointer(&envBlock[0]))
	}

	r1, _, e1 := winapi.ProcCreateProcessAsUserW.Call(
		uintptr(cfg.Token),
		0, // lpApplicationName (let Windows resolve PATH via command line)
		uintptr(unsafe.Pointer(cmdLinePtr)),
		0,
		0,
		inheritHandles,
		flags,
		envArg,
		uintptr(unsafe.Pointer(cwdPtr)),
		uintptr(unsafe.Pointer(&siEx)),
		uintptr(unsafe.Pointer(&pi)),
	)
	runtime.KeepAlive(attrBuf)
	runtime.KeepAlive(handleList)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(cmdLinePtr)
	runtime.KeepAlive(cwdPtr)
	runtime.KeepAlive(&siEx)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateProcessAsUserW: %w", e1)
	}

	return &SpawnedProcess{
		Process: pi.Process,
		Thread:  pi.Thread,
		PID:     pi.ProcessId,
	}, nil
}

// Resume resumes the primary thread of a suspended child process.
func (p *SpawnedProcess) Resume() error {
	r1, _, e1 := winapi.ProcResumeThread.Call(uintptr(p.Thread))
	if r1 == 0xFFFFFFFF {
		return fmt.Errorf("ResumeThread: %w", e1)
	}
	return nil
}

// CloseThread releases the primary thread handle.
func (p *SpawnedProcess) CloseThread() {
	if p == nil || p.Thread == 0 {
		return
	}
	winapi.CloseHandle(p.Thread)
	p.Thread = 0
}

// Close releases the process and thread handles.
func (p *SpawnedProcess) Close() {
	if p == nil {
		return
	}
	p.CloseThread()
	winapi.CloseHandle(p.Process)
	p.Process = 0
}

func buildCommandLine(cmd string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, syscall.EscapeArg(cmd))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

func buildEnvBlock(env []string) []uint16 {
	sorted := make([]string, len(env))
	copy(sorted, env)
	sort.Slice(sorted, func(i, j int) bool {
		ki, _, _ := strings.Cut(sorted[i], "=")
		kj, _, _ := strings.Cut(sorted[j], "=")
		return strings.ToUpper(ki) < strings.ToUpper(kj)
	})

	var block []uint16
	for _, kv := range sorted {
		if kv == "" {
			continue
		}
		u16, err := syscall.UTF16FromString(kv)
		if err != nil {
			continue
		}
		block = append(block, u16...) // includes trailing NUL
	}
	block = append(block, 0) // double-NUL terminator
	if len(block) == 1 {
		block = append(block, 0)
	}
	return block
}

// collectInheritableHandles returns deduplicated handles that are valid and have HANDLE_FLAG_INHERIT set.
func collectInheritableHandles(handles ...syscall.Handle) []syscall.Handle {
	seen := make(map[syscall.Handle]bool, len(handles))
	out := make([]syscall.Handle, 0, len(handles))
	for _, h := range handles {
		if h == 0 || h == syscall.InvalidHandle || seen[h] {
			continue
		}
		var flags uint32
		r1, _, _ := winapi.ProcGetHandleInformation.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&flags)),
		)
		if r1 == 0 || flags&winapi.HANDLE_FLAG_INHERIT == 0 {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}
