//go:build windows

package acl

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Kut1nashi/winsafe/internal/winapi"
)

const (
	seFileObject             = 1
	labelSecurityInformation = 0x00000010
	sddlRevision1            = 1
	lowMandatoryLabelSDDL    = "S:(ML;OICI;NW;;;LW)"
)

// SavedLabel records a directory's original Mandatory Integrity Label SACL so it can be restored on exit.
type SavedLabel struct {
	Path      string
	HadLabel  bool
	oldSD     uintptr
	oldSacl   uintptr
	wasActive bool
}

// ValidateAllowedDir checks that dir is safe to mark as Low-IL writable.
// It rejects drive roots, OS directories, %USERPROFILE% root, sensitive dot-directories, and AppData roots.
func ValidateAllowedDir(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("empty directory path")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", dir, err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = filepath.Clean(resolved)
	}

	// Drive root check (e.g. C:\, E:\)
	if filepath.Dir(abs) == abs {
		return "", fmt.Errorf("refusing dangerous --rw path (drive/filesystem root): %s", abs)
	}

	norm := normalizePath(abs)

	// Exact-match forbidden roots (subdirectories under temp inside AppData\Local\Temp must remain allowed)
	exactForbidden := []struct {
		env  string
		sub  string
		desc string
	}{
		{"USERPROFILE", "", "USERPROFILE root"},
		{"USERPROFILE", "Desktop", "Desktop root"},
		{"USERPROFILE", "Documents", "Documents root"},
		{"USERPROFILE", "AppData", "AppData root"},
		{"USERPROFILE", filepath.Join("AppData", "Local"), "AppData\\Local root"},
		{"USERPROFILE", filepath.Join("AppData", "Roaming"), "AppData\\Roaming root"},
		{"USERPROFILE", filepath.Join("AppData", "LocalLow"), "AppData\\LocalLow root"},
	}
	for _, f := range exactForbidden {
		base := os.Getenv(f.env)
		if base == "" {
			continue
		}
		target := normalizePath(filepath.Join(base, f.sub))
		if norm == target {
			return "", fmt.Errorf("refusing dangerous --rw path (%s): %s", f.desc, abs)
		}
	}

	// Prefix-match forbidden trees (both the directory itself and anything inside it)
	prefixForbidden := []struct {
		env  string
		sub  string
		desc string
	}{
		{"WINDIR", "", "Windows directory"},
		{"SYSTEMROOT", "", "Windows system root"},
		{"PROGRAMFILES", "", "Program Files"},
		{"PROGRAMFILES(X86)", "", "Program Files (x86)"},
		{"PROGRAMDATA", "", "ProgramData"},
		{"USERPROFILE", ".ssh", "SSH keys directory"},
		{"USERPROFILE", ".aws", "AWS credentials directory"},
		{"USERPROFILE", ".gnupg", "GnuPG keys directory"},
	}
	for _, f := range prefixForbidden {
		base := os.Getenv(f.env)
		if base == "" {
			continue
		}
		target := normalizePath(filepath.Join(base, f.sub))
		if norm == target || strings.HasPrefix(norm, target+`\`) {
			return "", fmt.Errorf("refusing dangerous --rw path (%s): %s", f.desc, abs)
		}
	}

	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("--rw directory %q: %w", abs, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("--rw path is not a directory: %s", abs)
	}

	return abs, nil
}

// ApplyLowMandatoryLabel saves the directory's current Mandatory Label SACL and applies
// S:(ML;OICI;NW;;;LW) so Low-IL sandboxed processes can create, modify, and delete files inside it.
func ApplyLowMandatoryLabel(dir string) (*SavedLabel, error) {
	pathPtr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}

	saved := &SavedLabel{Path: dir}
	var oldSacl uintptr
	var oldSD uintptr
	r1, _, _ := winapi.ProcGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(labelSecurityInformation),
		0, 0, 0,
		uintptr(unsafe.Pointer(&oldSacl)),
		uintptr(unsafe.Pointer(&oldSD)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("GetNamedSecurityInfoW(%s): %w", dir, syscall.Errno(r1))
	}
	saved.oldSD = oldSD
	saved.oldSacl = oldSacl
	saved.HadLabel = oldSacl != 0

	sddlPtr, err := syscall.UTF16PtrFromString(lowMandatoryLabelSDDL)
	if err != nil {
		saved.release()
		return nil, err
	}
	var lowSD uintptr
	r, _, e1 := winapi.ProcConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&lowSD)),
		0,
	)
	if r == 0 {
		saved.release()
		return nil, fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", e1)
	}
	defer winapi.LocalFree(lowSD)

	var saclPresent uint32
	var saclDefaulted uint32
	var lowSacl uintptr
	r, _, e1 = winapi.ProcGetSecurityDescriptorSacl.Call(
		lowSD,
		uintptr(unsafe.Pointer(&saclPresent)),
		uintptr(unsafe.Pointer(&lowSacl)),
		uintptr(unsafe.Pointer(&saclDefaulted)),
	)
	if r == 0 || saclPresent == 0 {
		saved.release()
		return nil, fmt.Errorf("GetSecurityDescriptorSacl: %w", e1)
	}

	r1, _, _ = winapi.ProcSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(labelSecurityInformation),
		0, 0, 0,
		lowSacl,
	)
	if r1 != 0 {
		saved.release()
		return nil, fmt.Errorf("SetNamedSecurityInfoW(Low-IL, %s): %w", dir, syscall.Errno(r1))
	}
	saved.wasActive = true
	return saved, nil
}

// Restore restores the directory's original Mandatory Label SACL (or clears the explicit Low label)
// and frees any saved Win32 security descriptor memory.
func (s *SavedLabel) Restore() error {
	if s == nil {
		return nil
	}
	defer s.release()
	if !s.wasActive {
		return nil
	}
	s.wasActive = false

	pathPtr, err := syscall.UTF16PtrFromString(s.Path)
	if err != nil {
		return err
	}
	var targetSacl uintptr
	if s.HadLabel {
		targetSacl = s.oldSacl
	}
	r1, _, _ := winapi.ProcSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(labelSecurityInformation),
		0, 0, 0,
		targetSacl,
	)
	if r1 != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW(restore, %s): %w", s.Path, syscall.Errno(r1))
	}
	return nil
}

// HasExplicitLowLabel reports whether dir currently has an explicit Mandatory Label SACL set.
// Primarily used by tests to verify label application and restoration.
func HasExplicitLowLabel(dir string) (bool, error) {
	pathPtr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return false, err
	}
	var sacl uintptr
	var sd uintptr
	r1, _, _ := winapi.ProcGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(labelSecurityInformation),
		0, 0, 0,
		uintptr(unsafe.Pointer(&sacl)),
		uintptr(unsafe.Pointer(&sd)),
	)
	if r1 != 0 {
		return false, fmt.Errorf("GetNamedSecurityInfoW(%s): %w", dir, syscall.Errno(r1))
	}
	defer winapi.LocalFree(sd)
	return sacl != 0, nil
}

func (s *SavedLabel) release() {
	if s.oldSD != 0 {
		winapi.LocalFree(s.oldSD)
		s.oldSD = 0
		s.oldSacl = 0
	}
}

func normalizePath(p string) string {
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = filepath.Clean(resolved)
	}
	return strings.ToUpper(strings.TrimRight(p, `\`))
}
