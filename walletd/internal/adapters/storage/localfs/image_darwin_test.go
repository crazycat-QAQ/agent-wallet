package localfs

import (
	"encoding/binary"
	"os"
	"testing"
)

func TestReleaseImageDependencyPaths(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = checkReleaseImage(f); err != nil {
		t.Fatal("current native test image", err)
	}
	for _, cmd := range []uint32{0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023} {
		for _, tc := range []struct {
			path string
			ok   bool
		}{{"/usr/lib/libSystem.B.dylib", true}, {"@rpath/custom", false}} {
			load := make([]byte, 24+len(tc.path)+1)
			binary.LittleEndian.PutUint32(load, cmd)
			binary.LittleEndian.PutUint32(load[4:], uint32(len(load)))
			binary.LittleEndian.PutUint32(load[8:], 24)
			copy(load[24:], tc.path)
			if trustedMachLoad(binary.LittleEndian, load) != tc.ok {
				t.Fatal(cmd, tc.path)
			}
		}
	}
}
