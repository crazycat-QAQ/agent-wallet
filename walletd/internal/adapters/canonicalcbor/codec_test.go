package canonicalcbor

import (
	"bytes"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"reflect"
	"sync"
	"testing"
)

func TestUninitializedCodecAndInvalidValuesReturnZero(t *testing.T) {
	ready, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*Codec{nil, {}, ready} {
		want := domaincore.ErrCanonicalCodecUnavailable
		if c == ready {
			want = domaincore.ErrInvalidArgument
		}
		for _, encode := range []func() ([]byte, error){
			func() ([]byte, error) { return c.EncodeAgentRequest(identitymodel.AgentRequest{}) },
			func() ([]byte, error) { return c.EncodeOwnerCommand(identitymodel.OwnerCommand{}) },
			func() ([]byte, error) { return c.EncodeRecoveryCommand(identitymodel.RecoveryCommand{}) },
			func() ([]byte, error) { return c.EncodePeerEnvelope(identitymodel.PeerEnvelope{}) },
			func() ([]byte, error) { return c.EncodeSignedAgentRequest(identitymodel.SignedAgentRequest{}) },
			func() ([]byte, error) { return c.EncodeSignedOwnerCommand(identitymodel.SignedOwnerCommand{}) },
			func() ([]byte, error) { return c.EncodeSignedRecoveryCommand(identitymodel.SignedRecoveryCommand{}) },
			func() ([]byte, error) { return c.EncodeSignedPeerEnvelope(identitymodel.SignedPeerEnvelope{}) },
		} {
			if b, err := encode(); b != nil || err != want {
				t.Fatalf("failed encode: %x, %v", b, err)
			}
		}
		for _, hash := range []func() (identitymodel.MessageDigest, error){
			func() (identitymodel.MessageDigest, error) { return c.HashAgentRequest(identitymodel.AgentRequest{}) },
			func() (identitymodel.MessageDigest, error) { return c.HashOwnerCommand(identitymodel.OwnerCommand{}) },
			func() (identitymodel.MessageDigest, error) {
				return c.HashRecoveryCommand(identitymodel.RecoveryCommand{})
			},
			func() (identitymodel.MessageDigest, error) { return c.HashPeerEnvelope(identitymodel.PeerEnvelope{}) },
		} {
			if h, err := hash(); h != (identitymodel.MessageDigest{}) || err != want {
				t.Fatalf("failed hash: %x, %v", h, err)
			}
		}
		if c == ready {
			want = domaincore.ErrInvalidMessageEncoding
		}
		for _, kind := range []string{"agent", "owner", "recovery", "peer"} {
			v, err := decodeSigned(c, kind, nil)
			if !reflect.ValueOf(v).IsZero() || err != want {
				t.Fatalf("failed decode: %#v, %v", v, err)
			}
		}
	}
}

func TestPublicDecodeRetainsStrictSchemaAdmission(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range messageCases(t, c.modes) {
		good := marshalFixture(t, c.modes, tc.wire)
		// The canonical top-level a2 can be represented as b8 02 in plain CBOR,
		// but the public decoder must reject this non-minimal representation.
		nonminimal := append([]byte{0xb8, 0x02}, good[1:]...)
		unknown := cloneFields(tc.fields)
		unknown[99] = "DO-NOT-EXPOSE-ATTACKER-CONTENT"
		missing := cloneFields(tc.fields)
		delete(fieldsAt(missing, []uint64{1, 1}), 9)
		null := cloneFields(tc.fields)
		fieldsAt(null, []uint64{1, 1})[6] = nil
		unordered := append([]byte{0xa2}, marshalFixture(t, c.modes, uint64(2))...)
		unordered = append(unordered, marshalFixture(t, c.modes, tc.fields[2])...)
		unordered = append(unordered, marshalFixture(t, c.modes, uint64(1))...)
		unordered = append(unordered, marshalFixture(t, c.modes, tc.fields[1])...)
		for _, bad := range [][]byte{
			{}, {0xf6}, {0xa0}, good[:len(good)-1], append(bytes.Clone(good), 0), nonminimal, unordered,
			marshalFixture(t, c.modes, unknown), marshalFixture(t, c.modes, missing), marshalFixture(t, c.modes, null),
			bytes.Repeat([]byte{0}, maxEncodedBytes+1),
		} {
			value, err := decodeSigned(c, tc.name, bad)
			if err != domaincore.ErrInvalidMessageEncoding || !reflect.ValueOf(value).IsZero() {
				t.Fatal("public decoder relaxed rejection or leaked output")
			}
			if err.Error() != "INVALID_MESSAGE_ENCODING" {
				t.Fatal("upstream error escaped")
			}
		}
	}
}

func TestHashRejectsDomainMismatchAndExcludesSignature(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range loadGolden(t).Vectors {
		value := fixture.signedValue(t)
		before, hash, err := encodeAndHash(c, value)
		if err != nil {
			t.Fatal(err)
		}
		changed := reflect.New(reflect.TypeOf(value)).Elem()
		changed.Set(reflect.ValueOf(value))
		sig := changed.FieldByName("Signature")
		sig.Index(0).SetUint(sig.Index(0).Uint() ^ 1)
		after, same, err := encodeAndHash(c, changed.Interface())
		if err != nil || hash != same || !bytes.Equal(before, after) {
			t.Fatal("signature affected signing preimage")
		}
		a, err := encodeSigned(c, value)
		if err != nil {
			t.Fatal(err)
		}
		b, err := encodeSigned(c, changed.Interface())
		if err != nil || bytes.Equal(a, b) {
			t.Fatal("signature missing from full envelope")
		}
		changed.FieldByName("Message").FieldByName("Header").FieldByName("Domain").SetString(string(identitymodel.DomainPolicyManifest))
		if b, h, err := encodeAndHash(c, changed.Interface()); err != domaincore.ErrInvalidArgument || b != nil || h != (identitymodel.MessageDigest{}) {
			t.Fatal("caller-selected domain accepted")
		}
	}
}

func signedFieldPaths(t *testing.T, value reflect.Value, path []int) [][]int {
	t.Helper()
	if value.Kind() != reflect.Struct {
		return [][]int{path}
	}
	var result [][]int
	for i := range value.NumField() {
		result = append(result, signedFieldPaths(t, value.Field(i), append(append([]int{}, path...), i))...)
	}
	return result
}

func TestEveryMessageFieldAffectsHashOrIsRejected(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range loadGolden(t).Vectors {
		value := fixture.signedValue(t)
		_, baseline, err := encodeAndHash(c, value)
		if err != nil {
			t.Fatal(err)
		}
		root := reflect.ValueOf(value)
		for _, path := range signedFieldPaths(t, root.FieldByName("Message"), nil) {
			changed := reflect.New(root.Type()).Elem()
			changed.Set(root)
			field := changed.FieldByName("Message").FieldByIndex(path)
			switch field.Kind() {
			case reflect.String:
				field.SetString("x" + field.String())
			case reflect.Uint64:
				field.SetUint(field.Uint() + 1)
			case reflect.Array:
				last := field.Index(field.Len() - 1)
				last.SetUint(last.Uint() ^ 1)
			default:
				t.Fatalf("unreviewed message field kind: %s", field.Kind())
			}
			_, h, err := encodeAndHash(c, changed.Interface())
			if err == nil && h == baseline {
				t.Fatalf("%s field %v is unbound", fixture.Name, path)
			}
			if err != nil && h != (identitymodel.MessageDigest{}) {
				t.Fatal("invalid changed message returned hash")
			}
		}
	}
}

func TestCodecConcurrentUse(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	vectors := loadGolden(t).Vectors
	var wg sync.WaitGroup
	for _, v := range vectors {
		value := v.signedValue(t)
		expected := fixtureBytes(t, v.SigningHashHex, 32)
		wg.Go(func() {
			for range 20 {
				wire, err := encodeSigned(c, value)
				if err != nil {
					t.Error(err)
					return
				}
				decoded, err := decodeSigned(c, v.Kind, wire)
				if err != nil || decoded != value {
					t.Error("concurrent decode changed message")
					return
				}
				_, hash, err := encodeAndHash(c, decoded)
				if err != nil || !bytes.Equal(hash[:], expected) {
					t.Error("concurrent hash differs")
					return
				}
			}
		})
	}
	wg.Wait()
}

func FuzzCanonicalCodec(f *testing.F) {
	c, err := New()
	if err != nil {
		f.Fatal(err)
	}
	for _, v := range loadGolden(f).Vectors {
		f.Add(unhex(f, v.SignedCBORHex))
	}
	f.Add([]byte{0xf6})
	f.Add([]byte{0xa0})
	f.Add([]byte{0xb8, 0x02})
	f.Fuzz(func(t *testing.T, input []byte) {
		before := bytes.Clone(input)
		for _, kind := range []string{"agent", "owner", "recovery", "peer"} {
			value, err := decodeSigned(c, kind, input)
			if err != nil {
				if err != domaincore.ErrInvalidMessageEncoding || !reflect.ValueOf(value).IsZero() {
					t.Fatal("partial value/unsafe error")
				}
				continue
			}
			wire, err := encodeSigned(c, value)
			if err != nil || !bytes.Equal(wire, input) {
				t.Fatal("decoder normalized a noncanonical message")
			}
			if _, _, err := encodeAndHash(c, value); err != nil {
				t.Fatal("accepted message cannot be hashed")
			}
		}
		if !bytes.Equal(input, before) {
			t.Fatal("caller input modified")
		}
	})
}
