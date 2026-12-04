//go:build darwin

package decoy

import (
	"os"
	"syscall"
)

func atimeMS(st os.FileInfo) int64 {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return sys.Atimespec.Sec*1000 + sys.Atimespec.Nsec/1e6
}
