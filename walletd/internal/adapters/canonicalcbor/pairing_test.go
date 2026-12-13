package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type pairingVector struct {
	Name string `json:"name"`
	Wire string `json:"wire_hex"`
	Hash string `json:"hash_hex"`
}

func pairingVectors(t testing.TB) []pairingVector {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("..", "..", "..", "..", "protocol", "testdata", "pairing-v1", "vectors.json"))
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Vectors []pairingVector `json:"vectors"`
	}
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	if len(v.Vectors) != 6 {
		t.Fatal("missing frozen vectors")
	}
	return v.Vectors
}
func checkPairingVector[T comparable](t *testing.T, c *PairingCodec, v pairingVector, decode func([]byte) (T, error), encode func(T) ([]byte, error), hash func(T) (identity.MessageDigest, error)) {
	t.Helper()
	raw, e := hex.DecodeString(v.Wire)
	if e != nil {
		t.Fatal(e)
	}
	out, e := decode(raw)
	if e != nil {
		t.Fatal(v.Name, e)
	}
	wire, e := encode(out)
	if e != nil || !bytes.Equal(wire, raw) {
		t.Fatal("independent wire mismatch", v.Name, e)
	}
	h, e := hash(out)
	if e != nil || hex.EncodeToString(h[:]) != v.Hash {
		t.Fatal("independent hash mismatch", v.Name, e)
	}
	for _, bad := range [][]byte{nil, {0xa0}, raw[:len(raw)-1], append(append([]byte{}, raw...), 0), bytes.Repeat([]byte{0}, MaxPairingEncodedBytes+1)} {
		var zero T
		if out, e := decode(bad); e == nil || out != zero {
			t.Fatal("invalid input published partial value", v.Name)
		}
	}
	var tree map[uint64]any
	if e = c.m.dec.Unmarshal(raw, &tree); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(map[uint64]any){func(m map[uint64]any) { m[99] = "unknown" }, func(m map[uint64]any) { delete(m, 1) }, func(m map[uint64]any) { m[2] = uint64(2) }, func(m map[uint64]any) { m[1] = model.SessionDomain + "-wrong" }, func(m map[uint64]any) { m[2] = nil }} {
		var m map[uint64]any
		if e = c.m.dec.Unmarshal(raw, &m); e != nil {
			t.Fatal(e)
		}
		change(m)
		bad, e := c.m.enc.Marshal(m)
		if e != nil {
			t.Fatal(e)
		}
		var zero T
		if value, e := decode(bad); e == nil || value != zero {
			t.Fatal("schema ambiguity admitted", v.Name)
		}
	}
}
func TestPairingGoldenVectorsAndClosedDomains(t *testing.T) {
	c, e := NewPairingCodec()
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range pairingVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			switch {
			case v.Name == "authorization":
				checkPairingVector(t, c, v, c.DecodePairingAuthorization, c.EncodePairingAuthorization, c.HashPairingAuthorization)
			case strings.HasPrefix(v.Name, "session-"):
				checkPairingVector(t, c, v, c.DecodePairingSession, c.EncodePairingSession, c.HashPairingSession)
			case v.Name == "instance-binding":
				checkPairingVector(t, c, v, c.DecodeInstanceBinding, c.EncodeInstanceBinding, c.HashInstanceBinding)
			default:
				checkPairingVector(t, c, v, c.DecodeWalletBinding, c.EncodeWalletBinding, c.HashWalletBinding)
			}
			raw, _ := hex.DecodeString(v.Wire)
			valid := 0
			if _, e := c.DecodePairingAuthorization(raw); e == nil {
				valid++
			}
			if _, e := c.DecodePairingSession(raw); e == nil {
				valid++
			}
			if _, e := c.DecodeInstanceBinding(raw); e == nil {
				valid++
			}
			if _, e := c.DecodeWalletBinding(raw); e == nil {
				valid++
			}
			if valid != 1 {
				t.Fatal("protocol domains interchangeable")
			}
		})
	}
}
func TestPairingBodyCommitmentsBindIdentityAndWalletScope(t *testing.T) {
	c, _ := NewPairingCodec()
	vectors := pairingVectors(t)
	raw, _ := hex.DecodeString(vectors[0].Wire)
	a, e := c.DecodePairingAuthorization(raw)
	if e != nil {
		t.Fatal(e)
	}
	h, _ := c.HashPairingAuthorization(a)
	for _, change := range []func(*model.Authorization){func(a *model.Authorization) { a.Environment = "other" }, func(a *model.Authorization) { a.PairingID = strings.Repeat("b", 64) }, func(a *model.Authorization) { a.IssuedAt++ }, func(a *model.Authorization) { a.ExpiresAt-- }, func(a *model.Authorization) { a.Devices.Local.DeviceID = "other-device" }, func(a *model.Authorization) { a.Devices.Local.Instance = "other-local" }, func(a *model.Authorization) { a.Devices.Policy.Instance = "other-policy" }, func(a *model.Authorization) { a.Devices.Policy.CredentialVersion++ }, func(a *model.Authorization) {
		a.Devices.Policy.Key.PublicKey[0] ^= 1
		a.Devices.Policy.Key.KeyID = identity.IdentityKeyID(a.Devices.Policy.Key.PublicKey)
	}} {
		b := a
		change(&b)
		hash, e := c.HashPairingAuthorization(b)
		if e != nil || hash == h {
			t.Fatal("pairing field not committed", e)
		}
	}
	raw, _ = hex.DecodeString(vectors[4].Wire)
	w, e := c.DecodeWalletBinding(raw)
	if e != nil {
		t.Fatal(e)
	}
	wh, _ := c.HashWalletBinding(w)
	for _, change := range []func(*model.WalletPeerBinding){func(w *model.WalletPeerBinding) { w.WalletID = "other" }, func(w *model.WalletPeerBinding) { w.KeyRef = "other" }, func(w *model.WalletPeerBinding) { w.InstanceBindingHash[0] ^= 1 }, func(w *model.WalletPeerBinding) { w.LocalPartyID = "c"; w.ParticipantSet = [2]string{"b", "c"} }, func(w *model.WalletPeerBinding) { w.IssuedAt++ }, func(w *model.WalletPeerBinding) { w.ExpiresAt++ }, func(w *model.WalletPeerBinding) { w.Version = 2; w.PreviousHash = wh }} {
		b := w
		change(&b)
		hash, e := c.HashWalletBinding(b)
		if e != nil || hash == wh {
			t.Fatal("wallet field not committed", e)
		}
	}
	s := model.Session{Authorization: a, AuthorizationHash: h, State: model.Authorized, Version: 2, UpdatedAt: a.IssuedAt + 1}
	if _, e := c.EncodePairingSession(s); e != nil {
		t.Fatal(e)
	}
	s.AuthorizationHash[0] ^= 1
	if _, e := c.EncodePairingSession(s); e == nil {
		t.Fatal("session hash detached from body")
	}
	var nilCodec *PairingCodec
	if _, e := nilCodec.EncodePairingAuthorization(a); e != core.ErrCanonicalCodecUnavailable {
		t.Fatal(e)
	}
}
