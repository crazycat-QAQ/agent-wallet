package canonicalcbor

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"os"
	"reflect"
	"testing"
)

type quotaGateVector struct{ Name, Body, Digest, Signed, Hash, Public, Settlement, SettlementHash string }

func quotaGateVectors(t testing.TB) []quotaGateVector {
	t.Helper()
	var vs []quotaGateVector
	b, e := os.ReadFile("../../../../protocol/testdata/exposure-v1/vectors.json")
	if e != nil || json.Unmarshal(b, &vs) != nil || len(vs) != 4 {
		t.Fatal(e)
	}
	return vs
}
func TestQuotaGateGoldenIndependent(t *testing.T) {
	ec, _ := NewExposureCodec()
	sc, _ := NewSettlementCodec()
	for _, v := range quotaGateVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			raw, _ := hex.DecodeString(v.Signed)
			r, e := ec.DecodeSignedExposure(raw)
			if e != nil {
				t.Fatal(e)
			}
			body, e := ec.EncodeExposure(r.Receipt)
			if e != nil || hex.EncodeToString(body) != v.Body {
				t.Fatal("body", e)
			}
			h, e := ec.HashExposure(r.Receipt)
			if e != nil || hex.EncodeToString(h[:]) != v.Digest {
				t.Fatal("digest", e)
			}
			pub, _ := hex.DecodeString(v.Public)
			if !ed25519.Verify(pub, h[:], r.Signature[:]) {
				t.Fatal("signature")
			}
			full, e := ec.HashSignedExposure(r)
			if e != nil || hex.EncodeToString(full[:]) != v.Hash {
				t.Fatal("full hash", e)
			}
			b, e := ec.EncodeSignedExposure(r)
			if e != nil || !bytes.Equal(b, raw) || r.Receipt.Request.MPC != nil {
				t.Fatal("local checkpoint")
			}
			settled, _ := hex.DecodeString(v.Settlement)
			s, e := sc.DecodeSettlement(settled)
			if e != nil {
				t.Fatal(e)
			}
			hash, e := sc.HashSettlement(s)
			if e != nil || hex.EncodeToString(hash[:]) != v.SettlementHash {
				t.Fatal("settlement hash", e)
			}
			if _, e = ec.DecodeSignedExposure(append(raw, 0)); e == nil {
				t.Fatal("trailing bytes")
			}
			if _, e = sc.DecodeSettlement(body); e == nil {
				t.Fatal("cross domain")
			}
		})
	}
}
func FuzzQuotaGateCanonical(f *testing.F) {
	ec, _ := NewExposureCodec()
	sc, _ := NewSettlementCodec()
	for _, v := range quotaGateVectors(f) {
		a, _ := hex.DecodeString(v.Signed)
		b, _ := hex.DecodeString(v.Settlement)
		f.Add(true, a)
		f.Add(false, b)
	}
	f.Fuzz(func(t *testing.T, exposure bool, raw []byte) {
		if exposure {
			r, e := ec.DecodeSignedExposure(raw)
			if e != nil {
				if !reflect.DeepEqual(r, quota.SignedExposure{}) {
					t.Fatal("stale exposure")
				}
				return
			}
			b, e := ec.EncodeSignedExposure(r)
			if e != nil || !bytes.Equal(b, raw) {
				t.Fatal("noncanonical exposure")
			}
		} else {
			r, e := sc.DecodeSettlement(raw)
			if e != nil {
				if !reflect.DeepEqual(r, quota.SettlementRecord{}) {
					t.Fatal("stale settlement")
				}
				return
			}
			b, e := sc.EncodeSettlement(r)
			if e != nil || !bytes.Equal(b, raw) {
				t.Fatal("noncanonical settlement")
			}
		}
	})
}

func FuzzQuotaStateTransitions(f *testing.F) {
	ec, _ := NewExposureCodec()
	raw, _ := hex.DecodeString(quotaGateVectors(f)[0].Signed)
	proof, e := ec.DecodeSignedExposure(raw)
	if e != nil {
		f.Fatal(e)
	}
	initial := proof.Receipt.Reservation
	f.Add([]byte{0, 1, 2, 3})
	f.Add([]byte{1, 3})
	f.Fuzz(func(t *testing.T, seq []byte) {
		if len(seq) > 100 {
			return
		}
		current := initial.Clone()
		for _, step := range seq {
			states := []quota.State{quota.Reserved, quota.Exposed, quota.Released, quota.Settled}
			next := current.Clone()
			next.State = states[step%4]
			next.Version++
			next.UpdatedAt = next.UpdatedAt.Add(1)
			next.Settlement = nil
			if next.State == quota.Settled {
				next.Settlement = &quota.Settlement{EvidenceHash: [32]byte{1}, Success: true, ActualGas: quota.Zero(), FinalizedAt: next.UpdatedAt}
			}
			err := current.ValidateUpdate(next)
			allowed := current.State == quota.Reserved && (next.State == quota.Exposed || next.State == quota.Released) || current.State == quota.Exposed && next.State == quota.Settled
			if (err == nil) != allowed {
				t.Fatal("bad state transition", current.State, next.State, err)
			}
			if err == nil {
				current = next
			}
		}
	})
}
