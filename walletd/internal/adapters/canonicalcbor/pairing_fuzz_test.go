package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"testing"
)

func pairingFuzzRoundTrip[T comparable](t *testing.T, raw []byte, decode func([]byte) (T, error), encode func(T) ([]byte, error), hash func(T) (identity.MessageDigest, error)) {
	t.Helper()
	v, e := decode(raw)
	if e != nil {
		var zero T
		if v != zero {
			t.Fatal("partial decode")
		}
		return
	}
	wire, e := encode(v)
	if e != nil || !bytes.Equal(raw, wire) {
		t.Fatal("noncanonical body accepted")
	}
	h, e := hash(v)
	if e != nil || h == (identity.MessageDigest{}) {
		t.Fatal("invalid commitment")
	}
}
func FuzzPairingCanonical(f *testing.F) {
	c, e := NewPairingCodec()
	if e != nil {
		f.Fatal(e)
	}
	for _, v := range pairingVectors(f) {
		raw, e := hex.DecodeString(v.Wire)
		if e != nil {
			f.Fatal(e)
		}
		f.Add(raw)
	}
	f.Add([]byte{0xa0})
	f.Add([]byte{0xbf, 0xff})
	f.Fuzz(func(t *testing.T, raw []byte) {
		pairingFuzzRoundTrip(t, raw, c.DecodePairingAuthorization, c.EncodePairingAuthorization, c.HashPairingAuthorization)
		pairingFuzzRoundTrip(t, raw, c.DecodePairingSession, c.EncodePairingSession, c.HashPairingSession)
		pairingFuzzRoundTrip(t, raw, c.DecodeInstanceBinding, c.EncodeInstanceBinding, c.HashInstanceBinding)
		pairingFuzzRoundTrip(t, raw, c.DecodeWalletBinding, c.EncodeWalletBinding, c.HashWalletBinding)
	})
}
