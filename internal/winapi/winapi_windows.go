//go:build windows

package winapi

import (
	"syscall"
	"unsafe"
)

var (
	ModKernel32 = syscall.NewLazyDLL("kernel32.dll")
	ModAdvapi32 = syscall.NewLazyDLL("advapi32.dll")

	// kernel32.dll procedures
	ProcGetCurrentProcess     = ModKernel32.NewProc("GetCurrentProcess")
	ProcCloseHandle           = ModKernel32.NewProc("CloseHandle")
	ProcLocalFree             = ModKernel32.NewProc("LocalFree")
	ProcDuplicateHandle       = ModKernel32.NewProc("DuplicateHandle")
	ProcResumeThread          = ModKernel32.NewProc("ResumeThread")
	ProcWaitForSingleObject   = ModKernel32.NewProc("WaitForSingleObject")
	ProcGetExitCodeProcess    = ModKernel32.NewProc("GetExitCodeProcess")
	ProcTerminateProcess      = ModKernel32.NewProc("TerminateProcess")
	ProcCreateJobObjectW      = ModKernel32.NewProc("CreateJobObjectW")
	ProcSetInfoJobObject      = ModKernel32.NewProc("SetInformationJobObject")
	ProcQueryInfoJobObject    = ModKernel32.NewProc("QueryInformationJobObject")
	ProcAssignProcessToJobObj = ModKernel32.NewProc("AssignProcessToJobObject")
	ProcTerminateJobObject    = ModKernel32.NewProc("TerminateJobObject")
	ProcCreateMutexW          = ModKernel32.NewProc("CreateMutexW")
	ProcReleaseMutex          = ModKernel32.NewProc("ReleaseMutex")
	ProcGetHandleInformation  = ModKernel32.NewProc("GetHandleInformation")
	ProcInitializeProcThreadAttributeList = ModKernel32.NewProc("InitializeProcThreadAttributeList")
	ProcUpdateProcThreadAttribute         = ModKernel32.NewProc("UpdateProcThreadAttribute")
	ProcDeleteProcThreadAttributeList     = ModKernel32.NewProc("DeleteProcThreadAttributeList")

	// advapi32.dll procedures
	ProcOpenProcessToken             = ModAdvapi32.NewProc("OpenProcessToken")
	ProcCreateRestrictedToken        = ModAdvapi32.NewProc("CreateRestrictedToken")
	ProcSetTokenInformation          = ModAdvapi32.NewProc("SetTokenInformation")
	ProcGetTokenInformation          = ModAdvapi32.NewProc("GetTokenInformation")
	ProcConvertStringSidToSidW       = ModAdvapi32.NewProc("ConvertStringSidToSidW")
	ProcConvertSidToStringSidW       = ModAdvapi32.NewProc("ConvertSidToStringSidW")
	ProcGetLengthSid                 = ModAdvapi32.NewProc("GetLengthSid")
	ProcCreateProcessAsUserW         = ModAdvapi32.NewProc("CreateProcessAsUserW")
	ProcConvertStringSDToSDW         = ModAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	ProcGetSecurityDescriptorSacl    = ModAdvapi32.NewProc("GetSecurityDescriptorSacl")
	ProcGetNamedSecurityInfoW        = ModAdvapi32.NewProc("GetNamedSecurityInfoW")
	ProcSetNamedSecurityInfoW        = ModAdvapi32.NewProc("SetNamedSecurityInfoW")
	ProcGetAclInformation            = ModAdvapi32.NewProc("GetAclInformation")
	ProcGetAce                       = ModAdvapi32.NewProc("GetAce")
)

const (
	DUPLICATE_SAME_ACCESS             = 0x00000002
	HANDLE_FLAG_INHERIT               = 0x00000001
	EXTENDED_STARTUPINFO_PRESENT      = 0x00080000
	PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
	WAIT_OBJECT_0                     = 0x00000000
	WAIT_ABANDONED        = 0x00000080
	WAIT_TIMEOUT          = 0x00000102
	WAIT_FAILED           = 0xFFFFFFFF
	INFINITE              = 0xFFFFFFFF
)

// CloseHandle safely closes a non-zero Win32 handle.
func CloseHandle(h syscall.Handle) {
	if h != 0 && h != syscall.InvalidHandle {
		_, _, _ = ProcCloseHandle.Call(uintptr(h))
	}
}

// LocalFree releases memory allocated by Win32 APIs such as ConvertStringSidToSidW.
func LocalFree(ptr uintptr) {
	if ptr != 0 {
		_, _, _ = ProcLocalFree.Call(ptr)
	}
}

// GetCurrentProcess returns the pseudo-handle for the current process.
func GetCurrentProcess() uintptr {
	h, _, _ := ProcGetCurrentProcess.Call()
	return h
}

// UTF16PtrFromStringOrNil returns nil for empty string, otherwise a null-terminated UTF-16 pointer.
func UTF16PtrFromStringOrNil(s string) (*uint16, error) {
	if s == "" {
		return nil, nil
	}
	return syscall.UTF16PtrFromString(s)
}

// ErrnoOrNil converts a non-zero Win32 error code into a syscall.Errno.
func ErrnoOrNil(r uintptr) error {
	if r == 0 {
		return nil
	}
	return syscall.Errno(r)
}

// CopyUTF16String copies a null-terminated UTF-16 string pointer to a Go string.
func CopyUTF16String(ptr *uint16) string {
	if ptr == nil {
		return ""
	}
	var out []uint16
	p := unsafe.Pointer(ptr)
	for i := 0; i < 32768; i++ {
		u := *(*uint16)(unsafe.Add(p, i*2))
		if u == 0 {
			break
		}
		out = append(out, u)
	}
	return syscall.UTF16ToString(out)
}
