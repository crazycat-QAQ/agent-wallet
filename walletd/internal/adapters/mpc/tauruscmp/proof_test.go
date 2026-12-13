package tauruscmp

import (
	"bytes"
	"encoding/binary"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/fxamacker/cbor/v2"
	"math/big"
	"testing"
)

func TestProofCBORBoundsBeforeUpstreamDecode(t *testing.T) {
	marshal := func(v any) []byte {
		raw, e := cbor.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	// Real round-4 mod/prm responses contain tagged, positive big integers.
	raw := marshal(map[string]any{"Mod": map[string]any{"W": new(big.Int).Lsh(big.NewInt(1), 2047)}})
	unchanged := bytes.Clone(raw)
	if preflightProof(raw, m.Keygen, 4, true) != nil || !bytes.Equal(raw, unchanged) {
		t.Fatal("legal tagged proof rejected or modified")
	}
	for name, data := range map[string][]byte{
		"huge integer":  marshal(map[string]any{"W": new(big.Int).Lsh(big.NewInt(1), 8200)}),
		"unknown tag":   marshal(map[string]any{"W": cbor.Tag{Number: 42, Content: []byte{1}}}),
		"duplicate key": []byte{0xa2, 0x61, 'W', 1, 0x61, 'W', 2},
		"nested bytes":  marshal(map[string]any{"N": make([]byte, 1025)}),
	} {
		if preflightProof(data, m.Keygen, 4, true) == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	for name, poly := range map[string][]byte{
		"declared billion points":   {0xff, 0xff, 0xff, 0xff, 0xa0},
		"missing count":             {1},
		"declared two, encoded one": append([]byte{0, 0, 0, 2}, marshal(map[string]any{"IsConstant": false, "Coefficients": [][]byte{make([]byte, 33)}})...),
	} {
		if preflightProof(marshal(map[string]any{"VSSPolynomial": poly}), m.Keygen, 3, true) == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	point := append([]byte{2}, bytes.Repeat([]byte{1}, 32)...)
	exp := append(binary.BigEndian.AppendUint32(nil, 1), marshal(map[string]any{"IsConstant": true, "Coefficients": [][]byte{point}})...)
	valid := marshal(map[string]any{"VSSPolynomial": exp})
	if preflightProof(valid, m.Refresh, 3, true) != nil || preflightProof(valid, m.Keygen, 3, true) == nil {
		t.Fatal("wrong coefficient count for operation")
	}
	if preflightProof(marshal(map[string]any{"VSSPolynomial": exp, "vsspolynomial": []byte{0xff, 0xff, 0xff, 0xff}}), m.Refresh, 3, true) == nil {
		t.Fatal("case-folded duplicate bypassed VSS preflight")
	}
}

func FuzzCMPInboundProof(f *testing.F) {
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xa0}, true)
	f.Add([]byte{0, 0, 0, 2, 0xa2, 0x6a, 'I', 's', 'C', 'o', 'n', 's', 't', 'a', 'n', 't', 0xf4}, false)
	f.Add([]byte{0xa1, 0x61, 'W', 0xc2, 0x42, 1, 2}, false)
	f.Fuzz(func(t *testing.T, data []byte, refresh bool) {
		if len(data) > m.MaxPayloadBytes {
			return
		}
		kind := m.Keygen
		if refresh {
			kind = m.Refresh
		}
		// Direct malformed outer proof, and attacker-selected length hidden in
		// a syntactically valid nested VSS byte string.
		_ = preflightProof(data, kind, 4, true)
		b, e := cbor.Marshal(map[string]any{"VSSPolynomial": data})
		if e != nil {
			t.Fatal(e)
		}
		if preflightProof(b, kind, 3, true) == nil && !validExponent(data, refresh) {
			t.Fatal("unchecked VSS prefix")
		}
	})
}
