package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"filippo.io/edwards25519"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"os"
	"reflect"
	"sync"
	"testing"
)

type keyVector struct{ Name, SeedHex, PublicKeyHex, KeyIDHex, MessageHex, SignatureHex string }

type messageVector struct {
	Name, Kind                                  string
	KeyIndex                                    int
	MessageHashHex, SignatureHex, SignedCBORHex string
}

type vectorFile struct {
	FormatVersion int
	Source        string
	Keys          []keyVector
	Messages      []messageVector
}

func vectors(t testing.TB) vectorFile {
	t.Helper()
	var v vectorFile
	raw, err := os.ReadFile("../../../../protocol/testdata/v1/ed25519_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.FormatVersion != 1 || len(v.Keys) != 3 || len(v.Messages) != 14 {
		t.Fatal("fixture contract changed")
	}
	return v
}

func decodeHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func secret(t testing.TB, b []byte) secretmodel.SecretBytes {
	t.Helper()
	s, err := secretmodel.NewSecretBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Destroy)
	return s
}

func fixture(t testing.TB) (*Ed25519, *canonicalcbor.Codec) {
	t.Helper()
	c, err := canonicalcbor.New()
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return a, c
}

func decodeMessage(t testing.TB, c *canonicalcbor.Codec, v messageVector) any {
	t.Helper()
	b := decodeHex(t, v.SignedCBORHex)
	var value any
	var err error
	switch v.Kind {
	case "agent":
		value, err = c.DecodeSignedAgentRequest(b)
	case "owner":
		value, err = c.DecodeSignedOwnerCommand(b)
	case "recovery":
		value, err = c.DecodeSignedRecoveryCommand(b)
	case "peer":
		value, err = c.DecodeSignedPeerEnvelope(b)
	default:
		t.Fatal("unknown fixture kind")
	}
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func verify(a *Ed25519, ctx context.Context, pub identitymodel.IdentityPublicKey, value any) error {
	switch v := value.(type) {
	case identitymodel.SignedAgentRequest:
		return a.VerifyAgentRequest(ctx, pub, v)
	case identitymodel.SignedOwnerCommand:
		return a.VerifyOwnerCommand(ctx, pub, v)
	case identitymodel.SignedRecoveryCommand:
		return a.VerifyRecoveryCommand(ctx, pub, v)
	case identitymodel.SignedPeerEnvelope:
		return a.VerifyPeerEnvelope(ctx, pub, v)
	default:
		panic("test type")
	}
}

func TestRFC8032PublicKeysIDsAndPrimitiveAnswers(t *testing.T) {
	a, _ := fixture(t)
	ctx := context.Background()
	for _, v := range vectors(t).Keys {
		t.Run(v.Name, func(t *testing.T) {
			raw := decodeHex(t, v.PublicKeyHex)
			pub, err := a.ParsePublicKey(raw)
			if err != nil {
				t.Fatal(err)
			}
			id, err := a.KeyID(pub)
			if err != nil || !bytes.Equal(id[:], decodeHex(t, v.KeyIDHex)) {
				t.Fatal("independent Key ID mismatch")
			}
			clear(raw)
			if !bytes.Equal(pub[:], decodeHex(t, v.PublicKeyHex)) {
				t.Fatal("public input alias")
			}
			seed := secret(t, decodeHex(t, v.SeedHex))
			derived, err := a.PublicKeyFromDeviceSeed(ctx, seed)
			if err != nil || derived != pub {
				t.Fatalf("RFC public key: %v", err)
			}
			var retained []byte
			err = useDeviceSeed(ctx, seed, func(private ed25519.PrivateKey, _ identitymodel.IdentityPublicKey) error {
				retained = private // Test-only observation after the callback has returned.
				signature := ed25519.Sign(private, decodeHex(t, v.MessageHex))
				if !bytes.Equal(signature, decodeHex(t, v.SignatureHex)) {
					t.Error("RFC signature differs")
				}
				return nil
			})
			if err != nil || !bytes.Equal(retained, make([]byte, 64)) {
				t.Fatal("expanded key not cleared")
			}
			if seed.Len() != 32 {
				t.Fatal("successful borrowing destroyed caller seed")
			}
		})
	}
}

// A different encoding in an occupied verification slot must still undergo
// the complete curve/subgroup checks. Invalid inputs cannot evict a valid hit.
func TestPublicPointCacheCollision(t *testing.T) {
	a, _ := fixture(t)
	raw := decodeHex(t, vectors(t).Keys[0].PublicKeyHex)
	good, err := a.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	bad := good
	for i := 1; i <= 255; i++ {
		bad[1] = good[1] ^ byte(i)
		if checkPoint(bad) != nil {
			if validatePublicKey(bad) == nil || validatePublicKey(good) != nil {
				t.Fatal("colliding public keys shared validation")
			}
			return
		}
	}
	t.Fatal("no invalid encoding in collision fixture")
}

func TestIndependentSignedMessageVectors(t *testing.T) {
	a, c := fixture(t)
	all := vectors(t)
	ctx := WithAgentSignatureScope(context.Background())
	for _, v := range all.Messages {
		t.Run(v.Name, func(t *testing.T) {
			pub, err := a.ParsePublicKey(decodeHex(t, all.Keys[v.KeyIndex].PublicKeyHex))
			if err != nil {
				t.Fatal(err)
			}
			value := decodeMessage(t, c, v)
			if err := verify(a, ctx, pub, value); err != nil {
				t.Fatalf("OpenSSL signature rejected: %v", err)
			}
			if err := verify(a, ctx, pub, value); err != nil {
				t.Fatal("repeat verification:", err)
			}
			// Change a well-formed field without changing the supplied signature.
			changed := reflect.New(reflect.TypeOf(value)).Elem()
			changed.Set(reflect.ValueOf(value))
			changed.FieldByName("Message").FieldByName("Header").FieldByName("BodyHash").Index(0).SetUint(99)
			if err := verify(a, ctx, pub, changed.Interface()); err != domaincore.ErrIdentitySignatureInvalid {
				t.Fatalf("tamper: %v", err)
			}
			changed.Set(reflect.ValueOf(value))
			changed.FieldByName("Signature").Index(0).SetUint(changed.FieldByName("Signature").Index(0).Uint() ^ 1)
			if err := verify(a, ctx, pub, changed.Interface()); err != domaincore.ErrIdentitySignatureInvalid {
				t.Fatal("signature mutation accepted")
			}
			other, _ := a.ParsePublicKey(decodeHex(t, all.Keys[(v.KeyIndex+1)%3].PublicKeyHex))
			if err := verify(a, ctx, other, value); err != domaincore.ErrIdentityKeyMismatch {
				t.Fatal("wrong key accepted")
			}
			changed.Set(reflect.ValueOf(value))
			otherID, _ := a.KeyID(other)
			changed.FieldByName("Message").FieldByName("Header").FieldByName("KeyID").Set(reflect.ValueOf(otherID))
			if err := verify(a, ctx, other, changed.Interface()); err != domaincore.ErrIdentitySignatureInvalid {
				t.Fatal("key substitution accepted")
			}
			if peer, ok := value.(identitymodel.SignedPeerEnvelope); ok {
				seed := secret(t, decodeHex(t, all.Keys[v.KeyIndex].SeedHex))
				got, err := a.SignPeerEnvelope(ctx, seed, peer.Message)
				if err != nil || got != peer {
					t.Fatalf("Device Sign differs from OpenSSL: %v", err)
				}
				hash, err := c.HashPeerEnvelope(peer.Message)
				if err != nil || !bytes.Equal(hash[:], decodeHex(t, v.MessageHashHex)) {
					t.Fatal("protocol hash differs")
				}
				wrong := secret(t, decodeHex(t, all.Keys[0].SeedHex))
				if got, err := a.SignPeerEnvelope(ctx, wrong, peer.Message); err != domaincore.ErrIdentityKeyMismatch || got != (identitymodel.SignedPeerEnvelope{}) {
					t.Fatal("wrong seed published signature")
				}
			}
		})
	}
}

func TestCanonicalPrimeOrderPublicKeys(t *testing.T) {
	a, _ := fixture(t)
	identity := make([]byte, 32)
	identity[0] = 1
	negativeOne := bytes.Repeat([]byte{0xff}, 32)
	negativeOne[0] = 0xec
	negativeOne[31] = 0x7f
	bad := [][]byte{nil, make([]byte, 31), make([]byte, 33), make([]byte, 32), identity, negativeOne}
	for i := 0; i < 19; i++ {
		for _, sign := range []byte{0, 0x80} {
			alias := bytes.Repeat([]byte{0xff}, 32)
			alias[0] = byte(0xed + i)
			alias[31] = 0x7f | sign
			bad = append(bad, alias)
		}
	}
	for _, base := range [][]byte{identity, negativeOne} {
		alias := bytes.Clone(base)
		alias[31] |= 0x80
		bad = append(bad, alias)
	}
	torsion, err := new(edwards25519.Point).SetBytes(negativeOne)
	if err != nil {
		t.Fatal(err)
	}
	mixed := new(edwards25519.Point).Add(edwards25519.NewGeneratorPoint(), torsion)
	bad = append(bad, mixed.Bytes())
	// A non-square curve encoding, found by the public parser; its shape is
	// otherwise canonical. This covers invalid points independently of length.
	for i := byte(2); i < 255; i++ {
		b := make([]byte, 32)
		b[0] = i
		if _, err := new(edwards25519.Point).SetBytes(b); err != nil {
			bad = append(bad, b)
			break
		}
	}
	for i, raw := range bad {
		if key, err := a.ParsePublicKey(raw); err != domaincore.ErrInvalidIdentityPublicKey || key != (identitymodel.IdentityPublicKey{}) {
			t.Fatalf("bad key %d admitted: %v", i, err)
		}
		if len(raw) == 32 {
			if id, err := a.KeyID(identitymodel.IdentityPublicKey(raw)); err != domaincore.ErrInvalidIdentityPublicKey || id != (identitymodel.SigningKeyID{}) {
				t.Fatal("KeyID bypassed point validation")
			}
		}
	}
	// Standard-library Verify can accept an identity-point forgery. Our key
	// admission must reject it before invoking mathematical signature verification.
	a2, c := fixture(t)
	all := vectors(t)
	v := decodeMessage(t, c, all.Messages[0]).(identitymodel.SignedAgentRequest)
	weak := identitymodel.IdentityPublicKey(identity)
	v.Message.Header.KeyID = keyID(weak)
	h, _ := c.HashAgentRequest(v.Message)
	var forged identitymodel.MessageSignature
	copy(forged[:32], edwards25519.NewGeneratorPoint().Bytes())
	forged[32] = 1
	_ = ed25519.Verify(identity, h[:], forged[:]) // Upstream may tighten admission independently.
	v.Signature = forged
	if err := a2.VerifyAgentRequest(context.Background(), weak, v); err != domaincore.ErrInvalidIdentityPublicKey {
		t.Fatal("weak key forgery admitted")
	}
}

func TestOwnerRecoveryAndEd25519VariantSeparation(t *testing.T) {
	a, c := fixture(t)
	all := vectors(t)
	ctx := context.Background()
	for _, f := range all.Messages {
		if f.Kind != "owner" {
			continue
		}
		v := decodeMessage(t, c, f).(identitymodel.SignedOwnerCommand)
		pub, _ := a.ParsePublicKey(decodeHex(t, all.Keys[f.KeyIndex].PublicKeyHex))
		r := identitymodel.SignedRecoveryCommand{Message: identitymodel.RecoveryCommand(v.Message), Signature: v.Signature}
		r.Message.Header.Domain = identitymodel.DomainRecoveryCommand
		if err := a.VerifyRecoveryCommand(ctx, pub, r); err != domaincore.ErrIdentitySignatureInvalid {
			t.Fatal("Owner signature crossed into Recovery")
		}
		break
	}
	peer := decodeMessage(t, c, all.Messages[len(all.Messages)-1]).(identitymodel.SignedPeerEnvelope)
	pub, _ := a.ParsePublicKey(decodeHex(t, all.Keys[2].PublicKeyHex))
	private := ed25519.NewKeyFromSeed(decodeHex(t, all.Keys[2].SeedHex))
	defer clear(private)
	h, _ := c.HashPeerEnvelope(peer.Message)
	ctxSignature, err := private.Sign(nil, h[:], &ed25519.Options{Context: "identity"})
	if err != nil {
		t.Fatal(err)
	}
	peer.Signature = identitymodel.MessageSignature(ctxSignature)
	if err := a.VerifyPeerEnvelope(ctx, pub, peer); err != domaincore.ErrIdentitySignatureInvalid {
		t.Fatal("Ed25519ctx accepted")
	}
	ph := sha512.Sum512(h[:])
	phSignature, err := private.Sign(nil, ph[:], &ed25519.Options{Hash: crypto.SHA512})
	if err != nil {
		t.Fatal(err)
	}
	peer.Signature = identitymodel.MessageSignature(phSignature)
	if err := a.VerifyPeerEnvelope(ctx, pub, peer); err != domaincore.ErrIdentitySignatureInvalid {
		t.Fatal("Ed25519ph accepted")
	}
	peer.Signature = identitymodel.MessageSignature(ed25519.Sign(private, h[:]))
	peer.Signature[63] = 0xff
	if err := a.VerifyPeerEnvelope(ctx, pub, peer); err != domaincore.ErrIdentitySignatureInvalid {
		t.Fatal("noncanonical signature scalar accepted")
	}
}

func TestIdentityConcurrentPublicOperations(t *testing.T) {
	a, c := fixture(t)
	all := vectors(t)
	var wg sync.WaitGroup
	for _, f := range all.Messages {
		v := decodeMessage(t, c, f)
		pub, _ := a.ParsePublicKey(decodeHex(t, all.Keys[f.KeyIndex].PublicKeyHex))
		wg.Go(func() {
			for range 10 {
				if err := verify(a, context.Background(), pub, v); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func FuzzIdentityPublicKeys(f *testing.F) {
	a, _ := fixture(f)
	for _, k := range vectors(f).Keys {
		f.Add(decodeHex(f, k.PublicKeyHex))
	}
	f.Add(make([]byte, 32))
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, raw []byte) {
		before := bytes.Clone(raw)
		pub, err := a.ParsePublicKey(raw)
		if err != nil {
			if err != domaincore.ErrInvalidIdentityPublicKey || pub != (identitymodel.IdentityPublicKey{}) {
				t.Fatal("unsafe public key failure")
			}
		} else {
			if len(raw) != 32 || !bytes.Equal(raw, pub[:]) {
				t.Fatal("key silently normalized")
			}
			if id, err := a.KeyID(pub); err != nil || id != (keyID(pub)) {
				t.Fatal("unstable key ID")
			}
		}
		if !bytes.Equal(raw, before) {
			t.Fatal("input mutated")
		}
	})
}

func FuzzIdentitySignatures(f *testing.F) {
	a, c := fixture(f)
	all := vectors(f)
	type candidate struct {
		key     identitymodel.IdentityPublicKey
		message any
	}
	var candidates []candidate
	for _, v := range all.Messages {
		pub, err := a.ParsePublicKey(decodeHex(f, all.Keys[v.KeyIndex].PublicKeyHex))
		if err != nil {
			f.Fatal(err)
		}
		candidates = append(candidates, candidate{pub, decodeMessage(f, c, v)})
		f.Add(decodeHex(f, v.SignatureHex))
	}
	f.Fuzz(func(t *testing.T, signature []byte) {
		// The wire codec checks exact lengths; this target explores every bit
		// pattern the fixed-size cryptographic port can receive.
		if len(signature) != 64 {
			return
		}
		for _, candidate := range candidates {
			changed := reflect.New(reflect.TypeOf(candidate.message)).Elem()
			changed.Set(reflect.ValueOf(candidate.message))
			changed.FieldByName("Signature").Set(reflect.ValueOf(identitymodel.MessageSignature(signature)))
			err := verify(a, context.Background(), candidate.key, changed.Interface())
			if err != nil && err != domaincore.ErrInvalidArgument && err != domaincore.ErrIdentitySignatureInvalid {
				t.Fatalf("unexpected verification failure: %v", err)
			}
		}
	})
}
