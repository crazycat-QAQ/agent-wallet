package tauruscmp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/cronokirby/saferith"
	"github.com/fxamacker/cbor/v2"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/paillier"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/pedersen"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
	cfg "github.com/taurusgroup/multi-party-sig/protocols/cmp/config"
)

func testScope() mpc.ConfigScope {
	return mpc.ConfigScope{ProtocolID: ProtocolID, Environment: "test", WalletID: "W1", KeyRef: "K1", LocalInstance: "local-a", PolicyInstance: "policy-b", LocalParty: "party-a", PolicyParty: "party-b", Role: core.RoleLocal}
}

// Public synthetic test sharing f(x)=7+3x; each party has separate public
// test Paillier factors. No saved wallet materials are used for these tests.
func publicConfigs(t testing.TB) [2]*cmp.Config {
	t.Helper()
	data, e := os.ReadFile("testdata/public-primes.json")
	if e != nil {
		t.Fatal(e)
	}
	var fixture struct{ Pairs [2][2]string }
	if e = json.Unmarshal(data, &fixture); e != nil {
		t.Fatal(e)
	}
	group := curve.Secp256k1{}
	scalar := func(v uint64) curve.Scalar { return group.NewScalar().SetNat(new(saferith.Nat).SetUint64(v)) }
	var out [2]*cmp.Config
	public := map[party.ID]*cfg.Public{}
	for i, id := range []party.ID{"party-a", "party-b"} {
		p, e := new(saferith.Nat).SetHex(strings.ToUpper(fixture.Pairs[i][0]))
		if e != nil {
			t.Fatal(e)
		}
		q, e := new(saferith.Nat).SetHex(strings.ToUpper(fixture.Pairs[i][1]))
		if e != nil {
			t.Fatal(e)
		}
		sk := paillier.NewSecretKeyFromPrimes(p, q)
		x := scalar(3).Mul(id.Scalar(group)).Add(scalar(7))
		y := scalar(uint64(91 + i))
		pd := pedersen.New(sk.Modulus(), new(saferith.Nat).SetUint64(4), new(saferith.Nat).SetUint64(16))
		public[id] = &cfg.Public{ECDSA: x.ActOnBase(), ElGamal: y.ActOnBase(), Paillier: sk.PublicKey, Pedersen: pd}
		out[i] = &cmp.Config{Group: group, ID: id, Threshold: 1, ECDSA: x, ElGamal: y, Paillier: sk, RID: bytes.Repeat([]byte{0x11}, 32), ChainKey: bytes.Repeat([]byte{0x22}, 32), Public: public}
	}
	return out
}
func TestConfigSecretRoundTripAndOwnership(t *testing.T) {
	ctx := context.Background()
	scope := testScope()
	configs := publicConfigs(t)
	blob, info, e := encodeConfig(ctx, scope, configs[0])
	if e != nil {
		t.Fatal(e)
	}
	defer blob.Destroy()
	got, e := InspectConfig(ctx, scope, blob)
	if e != nil || got != info {
		t.Fatal("failed to restore full Config", e)
	}
	for _, change := range []func(*mpc.ConfigScope){
		func(s *mpc.ConfigScope) { s.WalletID = "W2" }, func(s *mpc.ConfigScope) { s.KeyRef = "K2" }, func(s *mpc.ConfigScope) { s.Role = core.RolePolicy }, func(s *mpc.ConfigScope) { s.ProtocolID = "mpc/other/v1" },
		func(s *mpc.ConfigScope) { s.LocalParty = "third" }, func(s *mpc.ConfigScope) { s.Environment = "other" }, func(s *mpc.ConfigScope) { s.PolicyInstance = "other" },
	} {
		wrong := scope
		change(&wrong)
		if _, e := InspectConfig(ctx, wrong, blob); e == nil {
			t.Fatal("cross-scope config accepted")
		}
	}
	if text := fmt.Sprintf("%+v", blob); !strings.Contains(text, "REDACTED") {
		t.Fatal("secret formatting escaped")
	}
	if _, e = json.Marshal(blob); e == nil {
		t.Fatal("generic secret encoding")
	}
	alias := blob
	blob.Destroy()
	<-alias.Cleared()
	if _, e := InspectConfig(ctx, scope, alias); e == nil {
		t.Fatal("destroyed Config accepted")
	}
}
func TestConfigRejectsMalformedOrRewrittenSelfRow(t *testing.T) {
	scope := testScope()
	ctx := context.Background()
	raw, e := publicConfigs(t)[0].MarshalBinary()
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	for name, change := range map[string]func(*nativeConfigWire){
		"local share inconsistent": func(w *nativeConfigWire) { w.Public[0].ECDSA = w.Public[1].ECDSA },
		"wrong self modulus":       func(w *nativeConfigWire) { w.Public[0].N = w.Public[1].N },
		"own pedersen":             func(w *nativeConfigWire) { w.Public[0].S = w.Public[0].T },
		"missing prime":            func(w *nativeConfigWire) { w.P = nil },
		"same factors":             func(w *nativeConfigWire) { w.P = w.Q },
		"bad threshold":            func(w *nativeConfigWire) { w.Threshold = 0 },
		"wrong Party":              func(w *nativeConfigWire) { w.ID = "other" },
		"duplicate Party":          func(w *nativeConfigWire) { w.Public[0].ID = w.Public[1].ID },
		"zero chain key":           func(w *nativeConfigWire) { clear(w.ChainKey) },
		"hostile factor size":      func(w *nativeConfigWire) { w.Q = make([]byte, 8192) },
	} {
		t.Run(name, func(t *testing.T) {
			var w nativeConfigWire
			if e := decoder.Unmarshal(raw, &w); e != nil {
				t.Fatal(e)
			}
			change(&w)
			damaged, e := cbor.Marshal(w)
			if e != nil {
				t.Fatal(e)
			}
			secretWire := append(configPrefix(scope), damaged...)
			clear(damaged)
			b, e := secret.NewSecretBytes(secretWire)
			clear(secretWire)
			if e != nil {
				t.Fatal(e)
			}
			defer b.Destroy()
			info, e := InspectConfig(ctx, scope, b)
			if e == nil || info != (mpc.ConfigInfo{}) {
				t.Fatal("bad Config produced metadata")
			}
		})
	}
}

func TestNativeConfigReadsPreviousTagAndRejectsUnknownEnvelope(t *testing.T) {
	configs := publicConfigs(t)
	scope := testScope()
	ctx := context.Background()
	for i, name := range []string{"config-a.cbor", "config-b.cbor"} {
		if i == 1 {
			scope.Role = core.RolePolicy
		}
		raw, e := os.ReadFile("testdata/v0.7.0-alpha/" + name)
		if e != nil {
			t.Fatal(e)
		}
		native, e := configs[i].MarshalBinary()
		if e != nil || !bytes.Equal(raw, native) {
			t.Fatal("pinned writer changed historical Config encoding")
		}
		clear(native)
		packed := append(configPrefix(scope), raw...)
		blob, e := secret.NewSecretBytes(packed)
		if e != nil {
			t.Fatal(e)
		}
		got, e := InspectConfig(ctx, scope, blob)
		blob.Destroy()
		want, x := inspectNative(scope, configs[i])
		if e != nil || x != nil || got != want {
			t.Fatal("historical Config recovery", e, x)
		}
		packed[len("agent-wallet/taurus-cmp-config\x00")+3]++ // unknown encoding version
		bad, e := secret.NewSecretBytes(packed)
		clear(packed)
		clear(raw)
		if e != nil {
			t.Fatal(e)
		}
		_, e = InspectConfig(ctx, scope, bad)
		bad.Destroy()
		if e == nil {
			t.Fatal("unknown encoding accepted")
		}
	}
}

func TestCandidateMustBeRestorableAndRemainTwoOfTwo(t *testing.T) {
	scope := testScope()
	ctx := context.Background()
	configs := publicConfigs(t)
	// Corrupt a private factor while leaving the cached public modulus intact.
	configs[0].Paillier.P().SetUint64(3)
	blob, info, e := encodeConfig(ctx, scope, configs[0])
	if e == nil || blob.Len() != 0 || info != (mpc.ConfigInfo{}) {
		t.Fatal("published unrecoverable candidate")
	}
	configs = publicConfigs(t)
	configs[0].Public["party-b"].ECDSA = configs[0].Public["party-a"].ECDSA
	if _, _, e = encodeConfig(ctx, scope, configs[0]); e == nil {
		t.Fatal("accepted a constant sharing")
	}
}
