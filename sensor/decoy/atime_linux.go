//go:build linux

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
	return sys.Atim.Sec*1000 + sys.Atim.Nsec/1e6
}
