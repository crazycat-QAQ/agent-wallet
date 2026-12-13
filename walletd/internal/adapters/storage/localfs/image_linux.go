package localfs

import (
	"debug/elf"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"os"
)

// The shipped Linux walletd is a standalone CGO_ENABLED=0 image.
func checkReleaseImage(f *os.File) error {
	image, err := elf.NewFile(f)
	if err != nil {
		return core.ErrIsolationRequired
	}
	for _, p := range image.Progs {
		if p.Type == elf.PT_INTERP {
			return core.ErrIsolationRequired
		}
	}
	return nil
}
