//go:build windows

package decoy

import (
	"os"
	"syscall"
)

func atimeMS(st os.FileInfo) int64 {
	sys, ok := st.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return 0
	}
	// FILETIME: 100ns intervals since 1601-01-01.
	ft := int64(sys.LastAccessTime.HighDateTime)<<32 | int64(sys.LastAccessTime.LowDateTime)
	return (ft - 116444736000000000) / 10000
}
