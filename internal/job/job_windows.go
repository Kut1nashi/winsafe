//go:build windows

package job

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Kut1nashi/winsafe/internal/winapi"
)

const (
	// Job information classes
	jobObjectBasicAndIoAccountingInformation = 8
	jobObjectBasicUIRestrictions             = 4
	jobObjectExtendedLimitInformation        = 9

	// Limit flags
	jobObjectLimitActiveProcess  = 0x00000008
	jobObjectLimitJobMemory      = 0x00000200
	jobObjectLimitKillOnJobClose = 0x00002000

	// UI restriction flags
	uiLimitHandles          = 0x00000001
	uiLimitReadClipboard    = 0x00000002
	uiLimitWriteClipboard   = 0x00000004
	uiLimitSystemParameters = 0x00000008
	uiLimitDisplaySettings  = 0x00000010
	uiLimitGlobalAtoms      = 0x00000020
	uiLimitDesktop          = 0x00000040
	uiLimitExitWindows      = 0x00000080

	DefaultUIRestrictions = uiLimitHandles |
		uiLimitReadClipboard |
		uiLimitWriteClipboard |
		uiLimitSystemParameters |
		uiLimitDisplaySettings |
		uiLimitGlobalAtoms |
		uiLimitDesktop |
		uiLimitExitWindows
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	_                       uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	_                       uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectExtendedLimitInformationStruct struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type jobObjectBasicUIRestrictionsStruct struct {
	UIRestrictionsClass uint32
}

type jobObjectBasicAccountingInformation struct {
	TotalUserTime             int64
	TotalKernelTime           int64
	ThisPeriodTotalUserTime   int64
	ThisPeriodTotalKernelTime int64
	TotalPageFaultCount       uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

type jobObjectBasicAndIoAccountingInformationStruct struct {
	BasicInfo jobObjectBasicAccountingInformation
	IoInfo    ioCounters
}

// Options configures a Windows Job Object.
type Options struct {
	MaxMemoryBytes uint64
	MaxProcesses   uint32
	AllowClipboard bool
}

// Accounting holds runtime metrics queried from the Job Object before closure.
type Accounting struct {
	PeakJobMemoryBytes uint64 `json:"peak_job_memory_bytes"`
	TotalProcesses     uint32 `json:"total_processes"`
	ActiveProcesses    uint32 `json:"active_processes"`
	ReadOperations     uint64 `json:"read_operations"`
	WriteOperations    uint64 `json:"write_operations"`
	ReadBytes          uint64 `json:"read_bytes"`
	WriteBytes         uint64 `json:"write_bytes"`
}

// Object wraps a Win32 Job Object handle.
type Object struct {
	handle syscall.Handle
}

// Create allocates a new Job Object and applies KILL_ON_JOB_CLOSE, optional memory/process limits,
// and UI restrictions (clipboard blocking by default).
func Create(opts Options) (*Object, error) {
	h, _, e1 := winapi.ProcCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObjectW: %w", e1)
	}
	obj := &Object{handle: syscall.Handle(h)}

	var ext jobObjectExtendedLimitInformationStruct
	ext.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	if opts.MaxProcesses > 0 {
		ext.BasicLimitInformation.LimitFlags |= jobObjectLimitActiveProcess
		ext.BasicLimitInformation.ActiveProcessLimit = opts.MaxProcesses
	}
	if opts.MaxMemoryBytes > 0 {
		ext.BasicLimitInformation.LimitFlags |= jobObjectLimitJobMemory
		ext.JobMemoryLimit = uintptr(opts.MaxMemoryBytes)
	}

	r1, _, e1 := winapi.ProcSetInfoJobObject.Call(
		uintptr(obj.handle),
		uintptr(jobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&ext)),
		unsafe.Sizeof(ext),
	)
	if r1 == 0 {
		obj.Close()
		return nil, fmt.Errorf("SetInformationJobObject(ExtendedLimit): %w", e1)
	}

	uiFlags := uint32(DefaultUIRestrictions)
	if opts.AllowClipboard {
		uiFlags &^= uiLimitReadClipboard | uiLimitWriteClipboard
	}
	ui := jobObjectBasicUIRestrictionsStruct{UIRestrictionsClass: uiFlags}
	r1, _, e1 = winapi.ProcSetInfoJobObject.Call(
		uintptr(obj.handle),
		uintptr(jobObjectBasicUIRestrictions),
		uintptr(unsafe.Pointer(&ui)),
		unsafe.Sizeof(ui),
	)
	if r1 == 0 {
		obj.Close()
		return nil, fmt.Errorf("SetInformationJobObject(UIRestrictions): %w", e1)
	}

	return obj, nil
}

// AssignProcess attaches a process handle to the Job Object.
func (o *Object) AssignProcess(proc syscall.Handle) error {
	r1, _, e1 := winapi.ProcAssignProcessToJobObj.Call(uintptr(o.handle), uintptr(proc))
	if r1 == 0 {
		return fmt.Errorf("AssignProcessToJobObject: %w", e1)
	}
	return nil
}

// Terminate forcefully terminates every process currently in the Job Object tree.
func (o *Object) Terminate(exitCode uint32) error {
	r1, _, e1 := winapi.ProcTerminateJobObject.Call(uintptr(o.handle), uintptr(exitCode))
	if r1 == 0 {
		return fmt.Errorf("TerminateJobObject: %w", e1)
	}
	return nil
}

// QueryAccounting retrieves peak memory usage, process count, and I/O counters.
func (o *Object) QueryAccounting() (Accounting, error) {
	var acc Accounting
	var ext jobObjectExtendedLimitInformationStruct
	var retLen uint32
	r1, _, e1 := winapi.ProcQueryInfoJobObject.Call(
		uintptr(o.handle),
		uintptr(jobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&ext)),
		unsafe.Sizeof(ext),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 == 0 {
		return acc, fmt.Errorf("QueryInformationJobObject(ExtendedLimit): %w", e1)
	}
	acc.PeakJobMemoryBytes = uint64(ext.PeakJobMemoryUsed)

	var basic jobObjectBasicAndIoAccountingInformationStruct
	r1, _, e1 = winapi.ProcQueryInfoJobObject.Call(
		uintptr(o.handle),
		uintptr(jobObjectBasicAndIoAccountingInformation),
		uintptr(unsafe.Pointer(&basic)),
		unsafe.Sizeof(basic),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 == 0 {
		return acc, fmt.Errorf("QueryInformationJobObject(BasicAndIoAccounting): %w", e1)
	}
	acc.TotalProcesses = basic.BasicInfo.TotalProcesses
	acc.ActiveProcesses = basic.BasicInfo.ActiveProcesses
	acc.ReadOperations = basic.IoInfo.ReadOperationCount
	acc.WriteOperations = basic.IoInfo.WriteOperationCount
	acc.ReadBytes = basic.IoInfo.ReadTransferCount
	acc.WriteBytes = basic.IoInfo.WriteTransferCount
	return acc, nil
}

// Close closes the Job Object handle. Because KILL_ON_JOB_CLOSE is enabled,
// closing the handle terminates any remaining descendant processes.
func (o *Object) Close() {
	if o == nil {
		return
	}
	winapi.CloseHandle(o.handle)
	o.handle = 0
}

// ParseSize parses human-friendly memory sizes such as "256M", "512MB", "1G", "1024K", or plain bytes.
func ParseSize(s string) (uint64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	mult := uint64(1)
	switch {
	case strings.HasSuffix(s, "GB"):
		mult, s = 1<<30, strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "G"):
		mult, s = 1<<30, strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "MB"):
		mult, s = 1<<20, strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "M"):
		mult, s = 1<<20, strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "KB"):
		mult, s = 1<<10, strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "K"):
		mult, s = 1<<10, strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "B"):
		mult, s = 1, strings.TrimSuffix(s, "B")
	}
	s = strings.TrimSpace(s)
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid memory size %q: %w", s, err)
	}
	if n > (^uint64(0))/mult {
		return 0, fmt.Errorf("memory size overflow: %d", n)
	}
	return n * mult, nil
}
