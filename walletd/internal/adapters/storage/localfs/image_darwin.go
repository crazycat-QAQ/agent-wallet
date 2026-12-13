package localfs

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// debug/macho.ImportedLibraries reports only LC_LOAD_DYLIB. Check the other
// path-bearing commands defined in mach-o/loader.h on the same pinned image.
func checkReleaseImage(f *os.File) error {
	image, err := macho.NewFile(f)
	if err != nil || image.Type != macho.TypeExec {
		return core.ErrIsolationRequired
	}
	for _, load := range image.Loads {
		if !trustedMachLoad(image.ByteOrder, load.Raw()) {
			return core.ErrIsolationRequired
		}
	}
	return nil
}

func trustedMachLoad(order binary.ByteOrder, data []byte) bool {
	if len(data) < 8 {
		return false
	}
	const (
		loadDylinker    = 0xe
		loadWeakDylib   = 0x80000018
		reexportDylib   = 0x8000001f
		lazyLoadDylib   = 0x20
		loadUpwardDylib = 0x80000023
		dyldEnvironment = 0x27
	)
	cmd := order.Uint32(data)
	switch cmd {
	case uint32(macho.LoadCmdRpath), dyldEnvironment, 0x6, 0x9, 0x10:
		// Search overrides and legacy fixed-VM/prebound dependencies.
		return false
	case uint32(macho.LoadCmdDylib), loadWeakDylib, reexportDylib, lazyLoadDylib, loadUpwardDylib, loadDylinker:
		if len(data) < 12 {
			return false
		}
		offset := order.Uint32(data[8:12])
		if offset < 12 || uint64(offset) >= uint64(len(data)) {
			return false
		}
		end := bytes.IndexByte(data[offset:], 0)
		if end < 0 {
			return false
		}
		path := string(data[offset : offset+uint32(end)])
		if cmd == loadDylinker {
			return path == "/usr/lib/dyld"
		}
		return filepath.Clean(path) == path && (strings.HasPrefix(path, "/usr/lib/") || strings.HasPrefix(path, "/System/Library/"))
	default:
		return true
	}
}
