package password

import (
	"golang.org/x/crypto/argon2"
	"testing"
)

// Public synthetic inputs only. Profiles are at/above the RFC's 64 MiB,
// three-pass option; benchmark evidence selects the creation default.
func BenchmarkArgon2idProfiles(b *testing.B) {
	for _, p := range []struct {
		name   string
		memory uint32
		lanes  uint8
	}{
		{"64MiB-t3-p1", 64 * 1024, 1}, {"64MiB-t3-p4", 64 * 1024, 4}, {"128MiB-t3-p4", 128 * 1024, 4},
	} {
		b.Run(p.name, func(b *testing.B) {
			password := []byte("public-benchmark-password")
			salt := []byte("0123456789abcdef")
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				k := argon2.IDKey(password, salt, 3, p.memory, p.lanes, 32)
				clear(k)
			}
		})
	}
}
