package canonicalcbor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"os"
	"reflect"
	"testing"
)

const sharedVectorRoot = "../../../../protocol/testdata/v1/"

func sharedJSON(t testing.TB, name string, out any) {
	t.Helper()
	b, e := os.ReadFile(sharedVectorRoot + name)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, out); e != nil {
		t.Fatal(e)
	}
}

func referenceMessage(t testing.TB, v goldenVector) referenceMap {
	t.Helper()
	h := v.Input.Header
	header := referenceMap{1: h.APIVersion, 2: string(h.Domain), 3: h.Environment,
		4: referenceMap{1: string(h.Resource.Kind), 2: string(h.Resource.InstanceID), 3: string(h.Resource.WalletID)},
		5: string(h.Algorithm), 6: fixtureBytes(t, h.KeyIDHex, 32), 7: h.CredentialVersion, 8: string(h.BodyType), 9: fixtureBytes(t, h.BodyHashHex, 32)}
	r := v.Input.Request
	request := referenceMap{1: r.RequestID, 2: r.IdempotencyKey}
	p := v.Input.Replay
	replay := referenceMap{1: p.MessageID, 2: p.SessionID, 3: p.Sequence, 4: p.IssuedAt, 5: p.Expiry}
	switch v.Kind {
	case "agent":
		return referenceMap{1: header, 2: v.Input.AgentID, 3: replay, 4: request}
	case "owner", "recovery":
		return referenceMap{1: header, 2: v.Input.MessageID, 3: request, 4: v.Input.CommandSequence, 5: fixtureBytes(t, v.Input.PreviousCommandHashHex, 32), 6: v.Input.IssuedAt, 7: v.Input.Expiry}
	case "peer":
		return referenceMap{1: header, 2: string(v.Input.SenderInstanceID), 3: v.Input.SenderDeviceID, 4: string(v.Input.SenderRole), 5: replay, 6: request}
	}
	t.Fatal("unknown shared kind")
	return nil
}

func TestSharedReferencePrimitiveKnownAnswers(t *testing.T) {
	for _, test := range []struct {
		value any
		hex   string
	}{
		{uint64(0), "00"}, {uint64(23), "17"}, {uint64(24), "1818"},
		{uint64(9007199254740993), "1b0020000000000001"}, {^uint64(0), "1bffffffffffffffff"},
		{"水", "63e6b0b4"}, {[]byte{0, 255}, "4200ff"},
		{referenceMap{24: uint64(0), 1: uint64(0)}, "a20100181800"},
		{[]any{true, nil}, "82f5f6"},
	} {
		b, e := referenceEncode(test.value)
		if e != nil || hex.EncodeToString(b) != test.hex {
			t.Fatal("reference encoder known answer failed")
		}
		v, e := referenceDecode(unhex(t, test.hex))
		if e != nil || !reflect.DeepEqual(v, test.value) {
			t.Fatal("reference decoder known answer failed")
		}
	}
}

func TestSharedMessageIndependentGoReference(t *testing.T) {
	c, e := New()
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range loadGolden(t).Vectors {
		t.Run(v.Name, func(t *testing.T) {
			fields := referenceMessage(t, v)
			b, e := referenceEncode(fields)
			if e != nil || !bytes.Equal(b, unhex(t, v.MessageCBORHex)) {
				t.Fatal("independent Go encode disagrees with frozen bytes")
			}
			h := sha256.Sum256(append([]byte(v.Input.Header.Domain), b...))
			if hex.EncodeToString(h[:]) != v.SigningHashHex {
				t.Fatal("independent SigningHash changed")
			}
			envelope := referenceMap{1: fields, 2: fixtureBytes(t, v.SignatureHex, 64)}
			wire := unhex(t, v.SignedCBORHex)
			tree, e := referenceDecode(wire)
			if e != nil || !reflect.DeepEqual(tree, envelope) {
				t.Fatal("independent Go decode changed input fields")
			}
			value, e := decodeSigned(c, v.Kind, wire)
			if e != nil {
				t.Fatal(e)
			}
			actual, e := encodeSigned(c, value)
			if e != nil || !bytes.Equal(actual, wire) {
				t.Fatal("production codec differs from independent path")
			}
			clear(wire)
			detached, e := referenceEncode(tree)
			if e != nil || !bytes.Equal(detached, actual) {
				t.Fatal("independent decoder retained input")
			}
		})
	}
}

func TestSharedSignedProofIndependentGoReference(t *testing.T) {
	var signatures struct {
		Keys     []struct{ PublicKeyHex string }
		Messages []struct {
			Name, Kind, MessageHashHex, SignatureHex, SignedCBORHex string
			KeyIndex                                                int
		}
	}
	var proofs struct {
		Vectors []struct{ Name, Kind, ProofHashHex string }
	}
	sharedJSON(t, "ed25519_v1.json", &signatures)
	sharedJSON(t, "authenticated_proofs_v1.json", &proofs)
	if len(signatures.Messages) != 14 || len(proofs.Vectors) != 14 || len(signatures.Keys) != 3 {
		t.Fatal("shared proof coverage changed")
	}
	for i, v := range signatures.Messages {
		t.Run(v.Name, func(t *testing.T) {
			tree, e := referenceDecode(unhex(t, v.SignedCBORHex))
			if e != nil {
				t.Fatal(e)
			}
			envelope := tree.(referenceMap)
			message := envelope[1].(referenceMap)
			d := message[1].(referenceMap)[2].(string)
			b, e := referenceEncode(message)
			if e != nil {
				t.Fatal(e)
			}
			signing := sha256.Sum256(append([]byte(d), b...))
			if hex.EncodeToString(signing[:]) != v.MessageHashHex || !bytes.Equal(envelope[2].([]byte), unhex(t, v.SignatureHex)) {
				t.Fatal("signed fixture disagrees with reference")
			}
			pub := unhex(t, signatures.Keys[v.KeyIndex].PublicKeyHex)
			if !ed25519.Verify(pub, signing[:], envelope[2].([]byte)) {
				t.Fatal("independent Ed25519 signature failed")
			}
			wire, e := referenceEncode(envelope)
			if e != nil {
				t.Fatal(e)
			}
			proof := sha256.Sum256(append(append([]byte("agent-wallet/authenticated-proof/v1\x00"), []byte(d+"\x00")...), wire...))
			if proofs.Vectors[i].Name != v.Name || proofs.Vectors[i].Kind != v.Kind || hex.EncodeToString(proof[:]) != proofs.Vectors[i].ProofHashHex || proof == signing {
				t.Fatal("independent full ProofHash changed")
			}
		})
	}
}

func TestSharedDecodeRejectionVectors(t *testing.T) {
	var catalog struct {
		FormatVersion string
		Vectors       []struct {
			Name, Kind, Stage, SignedCBORHex string
			Canonical                        bool
		}
	}
	sharedJSON(t, "rejection_vectors_v1.json", &catalog)
	if catalog.FormatVersion != "1" || len(catalog.Vectors) != 104 {
		t.Fatal("rejection contract changed")
	}
	c, e := New()
	if e != nil {
		t.Fatal(e)
	}
	count := 0
	for _, v := range catalog.Vectors {
		if v.Stage != "decode" {
			continue
		}
		count++
		t.Run(v.Name, func(t *testing.T) {
			wire := unhex(t, v.SignedCBORHex)
			_, e := referenceDecode(wire)
			if (e == nil) != v.Canonical {
				t.Fatal("independent parser disagrees on canonical syntax")
			}
			got, e := decodeSigned(c, v.Kind, wire)
			if e != domaincore.ErrInvalidMessageEncoding || !reflect.ValueOf(got).IsZero() {
				t.Fatal("bad envelope accepted or partial message escaped")
			}
		})
	}
	if count != 84 {
		t.Fatal("missing decode rejections")
	}
}

func FuzzSharedCanonicalReference(f *testing.F) {
	for _, v := range loadGolden(f).Vectors {
		f.Add(unhex(f, v.SignedCBORHex))
	}
	var catalog struct {
		Vectors []struct{ SignedCBORHex string }
	}
	sharedJSON(f, "rejection_vectors_v1.json", &catalog)
	for _, v := range catalog.Vectors {
		if v.SignedCBORHex != "" {
			f.Add(unhex(f, v.SignedCBORHex))
		}
	}
	c, err := New()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		tree, referenceErr := referenceDecode(data)
		if referenceErr == nil {
			b, err := referenceEncode(tree)
			if err != nil || !bytes.Equal(b, data) {
				t.Fatal("reference failed exact re-encode")
			}
		}
		for _, kind := range []string{"agent", "owner", "recovery", "peer"} {
			v, err := decodeSigned(c, kind, data)
			if err != nil {
				continue
			}
			if referenceErr != nil {
				t.Fatal("production accepted bytes outside independent protocol subset")
			}
			b, err := encodeSigned(c, v)
			if err != nil || !bytes.Equal(b, data) {
				t.Fatal("production/reference byte disagreement")
			}
		}
	})
}
