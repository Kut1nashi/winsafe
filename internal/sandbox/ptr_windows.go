//go:build windows

package sandbox

import "unsafe"

func unsafeUint32Ptr(p *uint32) unsafe.Pointer {
	return unsafe.Pointer(p)
}
