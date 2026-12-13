package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"reflect"
	"sync"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

func TestPolicyManifestIndependentVectors(t *testing.T) {
	c, err := NewPolicyManifestCodec()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range policyvectors.Load(t) {
		t.Run(v.Name, func(t *testing.T) {
			m := v.Manifest(t)
			expected := policyvectors.Hex(t, v.CborHex)
			encoded, err := c.EncodeManifest(m)
			if err != nil || !bytes.Equal(encoded, expected) {
				t.Fatalf("independent encoding mismatch: %v", err)
			}
			hash, err := c.HashManifest(m)
			if err != nil || hex.EncodeToString(hash[:]) != v.HashHex {
				t.Fatal("independent manifest hash mismatch", err)
			}
			rules, err := c.HashRules(m.Fields().Rules)
			if err != nil || hex.EncodeToString(rules[:]) != v.RulesHashHex {
				t.Fatal("independent rules hash mismatch", err)
			}
			decoded, err := c.DecodeManifest(expected)
			if err != nil || !reflect.DeepEqual(decoded.Fields(), m.Fields()) {
				t.Fatal("independent decode mismatch", err)
			}
			signed := v.Signed(t)
			raw, err := c.EncodeSignedManifest(signed)
			if err != nil || hex.EncodeToString(raw) != v.SignedCborHex {
				t.Fatal("independent envelope mismatch", err)
			}
			got, err := c.DecodeSignedManifest(policyvectors.Hex(t, v.SignedCborHex))
			if err != nil || !reflect.DeepEqual(got, signed) {
				t.Fatal("independent signed decode mismatch", err)
			}
			for i := range expected {
				expected[i] ^= 255
			}
			encoded[0] ^= 255
			if decoded.Validate() != nil {
				t.Fatal("input bytes retained")
			}
		})
	}
}

type policyWirePath []any

func policyMapPaths(value any, path policyWirePath) []policyWirePath {
	var result []policyWirePath
	switch v := value.(type) {
	case map[any]any:
		result = append(result, append(policyWirePath{}, path...))
		for key, item := range v {
			next := append(append(policyWirePath{}, path...), key)
			result = append(result, policyMapPaths(item, next)...)
		}
	case []any:
		for i, item := range v {
			next := append(append(policyWirePath{}, path...), i)
			result = append(result, policyMapPaths(item, next)...)
		}
	}
	return result
}
func policyWireAt(tree any, path policyWirePath) map[any]any {
	for _, step := range path {
		if i, ok := step.(int); ok {
			tree = tree.([]any)[i]
		} else {
			tree = tree.(map[any]any)[step]
		}
	}
	return tree.(map[any]any)
}

func TestPolicyManifestRejectsEveryMissingNullAndUnknownField(t *testing.T) {
	c, _ := NewPolicyManifestCodec()
	vectors := policyvectors.Load(t)
	for _, v := range []policyvectors.Vector{vectors[0], vectors[2]} {
		raw := policyvectors.Hex(t, v.SignedCborHex)
		var tree any
		if err := c.modes.dec.Unmarshal(raw, &tree); err != nil {
			t.Fatal(err)
		}
		for _, path := range policyMapPaths(tree, nil) {
			original := policyWireAt(tree, path)
			for key := range original {
				for _, mode := range []string{"missing", "null", "unknown"} {
					t.Run(fmt.Sprint(v.Name, path, key, mode), func(t *testing.T) {
						var copyTree any
						if err := c.modes.dec.Unmarshal(raw, &copyTree); err != nil {
							t.Fatal(err)
						}
						m := policyWireAt(copyTree, path)
						switch mode {
						case "missing":
							delete(m, key)
						case "null":
							m[key] = nil
						case "unknown":
							m[uint64(99)] = uint64(1)
						}
						bad, err := c.modes.enc.Marshal(copyTree)
						if err != nil {
							t.Fatal(err)
						}
						got, err := c.DecodeSignedManifest(bad)
						if err != domaincore.ErrInvalidMessageEncoding || !reflect.DeepEqual(got, policymodel.SignedManifest{}) {
							t.Fatal("schema mutation accepted or partial value returned", err)
						}
					})
				}
			}
		}
	}
}

func TestPolicyManifestRejectsWireAliasesAndTamperedCommitments(t *testing.T) {
	c, _ := NewPolicyManifestCodec()
	v := policyvectors.Load(t)[0]
	raw := policyvectors.Hex(t, v.SignedCborHex)
	cases := map[string]func(map[any]any){
		"claimed manifest hash": func(m map[any]any) { m[uint64(2)].([]byte)[0] ^= 1 },
		"signature wrong width": func(m map[any]any) { m[uint64(3)] = []byte{1} },
		"zero signature":        func(m map[any]any) { m[uint64(3)] = make([]byte, 64) },
		"signature byte array": func(m map[any]any) {
			b := m[uint64(3)].([]byte)
			a := make([]uint64, len(b))
			for i, v := range b {
				a[i] = uint64(v)
			}
			m[uint64(3)] = a
		},
		"domain substitution":       func(m map[any]any) { m[uint64(1)].(map[any]any)[uint64(1)] = "agent-wallet/owner-command/v1" },
		"algorithm substitution":    func(m map[any]any) { m[uint64(1)].(map[any]any)[uint64(9)] = "ed25519ph" },
		"rules hash mismatch":       func(m map[any]any) { m[uint64(1)].(map[any]any)[uint64(15)].([]byte)[0] ^= 1 },
		"float version":             func(m map[any]any) { m[uint64(1)].(map[any]any)[uint64(7)] = float64(1) },
		"string version":            func(m map[any]any) { m[uint64(1)].(map[any]any)[uint64(7)] = "1" },
		"negative version":          func(m map[any]any) { m[uint64(1)].(map[any]any)[uint64(7)] = int64(-1) },
		"unsigned content modified": func(m map[any]any) { m[uint64(1)].(map[any]any)[uint64(5)] = "other-wallet" },
		"decimals truncation": func(m map[any]any) {
			r := m[uint64(1)].(map[any]any)[uint64(16)].(map[any]any)
			e := r[uint64(6)].([]any)[0].(map[any]any)
			e[uint64(10)].(map[any]any)[uint64(1)] = uint64(274)
		},
		"profile version truncation": func(m map[any]any) {
			r := m[uint64(1)].(map[any]any)[uint64(16)].(map[any]any)
			e := r[uint64(6)].([]any)[0].(map[any]any)
			e[uint64(4)] = uint64(1<<32 + 1)
		},
		"numeric key alias": func(m map[any]any) { m["1"] = m[uint64(1)]; delete(m, uint64(1)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			var tree map[any]any
			if err := c.modes.dec.Unmarshal(raw, &tree); err != nil {
				t.Fatal(err)
			}
			mutate(tree)
			bad, err := c.modes.enc.Marshal(tree)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := c.DecodeSignedManifest(bad); err == nil || !reflect.DeepEqual(got, policymodel.SignedManifest{}) {
				t.Fatal("bad wire accepted", err)
			}
		})
	}
	for _, bad := range [][]byte{nil, {}, append(append([]byte{}, raw...), 0), append([]byte{0xb8, 3}, raw[1:]...), append([]byte{0xc0}, raw...), bytes.Repeat([]byte{0}, MaxPolicyEncodedBytes+1), append([]byte{0xa4, 1, 0}, raw[1:]...)} {
		if _, err := c.DecodeSignedManifest(bad); err != domaincore.ErrInvalidMessageEncoding {
			t.Fatal("invalid framing accepted", err)
		}
	}
}

func TestPolicyCodecZeroAndConcurrentUse(t *testing.T) {
	var zero *PolicyManifestCodec
	if _, err := zero.EncodeManifest(policymodel.Manifest{}); err != domaincore.ErrCanonicalCodecUnavailable {
		t.Fatal(err)
	}
	if _, err := zero.DecodeManifest(nil); err != domaincore.ErrCanonicalCodecUnavailable {
		t.Fatal(err)
	}
	if _, err := zero.HashRules(policymodel.Rules{}); err != domaincore.ErrCanonicalCodecUnavailable {
		t.Fatal(err)
	}
	c, _ := NewPolicyManifestCodec()
	v := policyvectors.Load(t)[0]
	signed := v.Signed(t)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			for range 10 {
				b, err := c.EncodeSignedManifest(signed)
				if err != nil {
					t.Error(err)
					return
				}
				if _, err = c.DecodeSignedManifest(b); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func FuzzPolicyManifestCanonical(f *testing.F) {
	c, _ := NewPolicyManifestCodec()
	for _, v := range policyvectors.Load(f) {
		f.Add(policyvectors.Hex(f, v.SignedCborHex))
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := c.DecodeSignedManifest(raw)
		if err != nil {
			if !reflect.DeepEqual(got, policymodel.SignedManifest{}) {
				t.Fatal("partial result")
			}
			return
		}
		again, err := c.EncodeSignedManifest(got)
		if err != nil || !bytes.Equal(raw, again) {
			t.Fatal("accepted noncanonical wire")
		}
		if got.Validate() != nil {
			t.Fatal("accepted invalid value")
		}
	})
}
