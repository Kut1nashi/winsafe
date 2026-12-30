//go:build windows

package acl

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Kut1nashi/winsafe/internal/winapi"
)

// PathLock holds an acquired cross-process Windows Named Mutex for a canonical directory path.
type PathLock struct {
	Path         string
	Name         string
	handle       syscall.Handle
	held         bool
	lockedThread bool
}

// CanonicalLockKey returns a normalized lowercase absolute path key for lock naming and overlap checks.
func CanonicalLockKey(p string) string {
	clean := filepath.Clean(p)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = filepath.Clean(abs)
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = filepath.Clean(resolved)
	}
	clean = strings.TrimRight(clean, `\`)
	return strings.ToLower(clean)
}

// MutexName computes the cross-process named mutex identifier for a canonical path.
// Format: Local\winsafe-rw-<first-32-hex-of-sha256(canonPath)>
func MutexName(canonPath string) string {
	sum := sha256.Sum256([]byte(canonPath))
	return `Local\winsafe-rw-` + hex.EncodeToString(sum[:16])
}

// CheckNoOverlap rejects overlapping parent/child directory paths within a single invocation.
// Identical canonical paths are allowed and ignored by this check.
func CheckNoOverlap(paths []string) error {
	type entry struct {
		raw string
		key string
	}
	seen := make(map[string]bool, len(paths))
	entries := make([]entry, 0, len(paths))
	for _, p := range paths {
		key := CanonicalLockKey(p)
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, entry{raw: p, key: key})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].key < entries[j].key
	})
	for i := 0; i < len(entries); i++ {
		prefix := entries[i].key + `\`
		for j := i + 1; j < len(entries); j++ {
			if strings.HasPrefix(entries[j].key, prefix) {
				return fmt.Errorf("overlapping --rw paths are not supported: %q contains %q", entries[i].raw, entries[j].raw)
			}
		}
	}
	return nil
}

// AcquirePathLocks deduplicates and sorts paths canonically, then acquires a cross-process
// Windows Named Mutex for every path in canonical order to prevent AB/BA deadlocks.
// Because Windows mutexes have OS-thread ownership, this function pins the calling goroutine
// to its current OS thread via runtime.LockOSThread until ReleasePathLocks is called on the
// same goroutine. If any acquisition fails, all previously acquired locks are released in
// reverse order and the thread is unlocked.
func AcquirePathLocks(paths []string) ([]*PathLock, error) {
	seen := make(map[string]string, len(paths))
	keys := make([]string, 0, len(paths))
	for _, p := range paths {
		key := CanonicalLockKey(p)
		if _, exists := seen[key]; !exists {
			seen[key] = p
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	sort.Strings(keys)

	runtime.LockOSThread()
	locks := make([]*PathLock, 0, len(keys))
	for i, key := range keys {
		lock, err := acquireSingleMutex(seen[key], MutexName(key))
		if err != nil {
			for j := len(locks) - 1; j >= 0; j-- {
				locks[j].Release()
			}
			runtime.UnlockOSThread()
			return nil, err
		}
		if i == 0 {
			lock.lockedThread = true
		}
		locks = append(locks, lock)
	}
	return locks, nil
}

func acquireSingleMutex(path, name string) (*PathLock, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("encode mutex name for %q: %w", path, err)
	}
	r1, _, e1 := winapi.ProcCreateMutexW.Call(
		0, // default security attributes
		0, // bInitialOwner = FALSE
		uintptr(unsafe.Pointer(namePtr)),
	)
	runtime.KeepAlive(namePtr)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateMutexW(%s): %w", name, e1)
	}
	h := syscall.Handle(r1)

	waitRes, _, waitErr := winapi.ProcWaitForSingleObject.Call(
		uintptr(h),
		uintptr(winapi.INFINITE),
	)
	switch waitRes {
	case winapi.WAIT_OBJECT_0, winapi.WAIT_ABANDONED:
		return &PathLock{
			Path:   path,
			Name:   name,
			handle: h,
			held:   true,
		}, nil
	default:
		winapi.CloseHandle(h)
		return nil, fmt.Errorf("WaitForSingleObject(mutex %s, res=0x%x): %w", name, waitRes, waitErr)
	}
}

// Release releases and closes a single PathLock. Safe to call multiple times.
// Must be called on the same goroutine that acquired the lock.
func (l *PathLock) Release() {
	if l == nil || l.handle == 0 {
		return
	}
	if l.held {
		_, _, _ = winapi.ProcReleaseMutex.Call(uintptr(l.handle))
		l.held = false
	}
	winapi.CloseHandle(l.handle)
	l.handle = 0
	if l.lockedThread {
		l.lockedThread = false
		runtime.UnlockOSThread()
	}
}

// ReleasePathLocks releases all locks in reverse acquisition order.
func ReleasePathLocks(locks []*PathLock) {
	for i := len(locks) - 1; i >= 0; i-- {
		locks[i].Release()
	}
}
