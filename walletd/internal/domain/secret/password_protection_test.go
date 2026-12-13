package secret_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"testing"
)

func TestArgonParameterEncodingAndPolicy(t *testing.T) {
	p := secretmodel.DefaultArgon2idParameters()
	encoded, err := p.MarshalBinary()
	wantError(t, err, nil)
	if hex.EncodeToString(encoded) != "011300020000000000030420" {
		t.Fatal("password parameter profile changed")
	}
	decoded, err := secretmodel.ParseArgon2idParameters(encoded)
	wantError(t, err, nil)
	if decoded != p {
		t.Fatal("parameter roundtrip differs")
	}
	for _, change := range []func(*secretmodel.Argon2idParameters){
		func(p *secretmodel.Argon2idParameters) { p.MemoryKiB = secretmodel.MinArgonMemoryKiB - 1 },
		func(p *secretmodel.Argon2idParameters) { p.MemoryKiB = secretmodel.MaxArgonMemoryKiB + 1 },
		func(p *secretmodel.Argon2idParameters) { p.Iterations = secretmodel.MinArgonIterations - 1 },
		func(p *secretmodel.Argon2idParameters) { p.Iterations = secretmodel.MaxArgonIterations + 1 },
		func(p *secretmodel.Argon2idParameters) { p.Parallelism = 0 },
		func(p *secretmodel.Argon2idParameters) { p.Parallelism = 5 },
		func(p *secretmodel.Argon2idParameters) { p.MemoryKiB++ },
		func(p *secretmodel.Argon2idParameters) { p.KeyBytes = 16 },
	} {
		bad := p
		change(&bad)
		wantError(t, bad.Validate(), domaincore.ErrInvalidEnvelope)
		b, err := bad.MarshalBinary()
		wantError(t, err, domaincore.ErrInvalidEnvelope)
		if b != nil {
			t.Fatal("bad parameters encoded")
		}
	}
	for _, b := range [][]byte{nil, encoded[:11], append(bytes.Clone(encoded), 0)} {
		_, err := secretmodel.ParseArgon2idParameters(b)
		wantError(t, err, domaincore.ErrInvalidEnvelope)
	}
	for _, i := range []int{0, 1} {
		b := bytes.Clone(encoded)
		b[i]++
		_, err := secretmodel.ParseArgon2idParameters(b)
		wantError(t, err, domaincore.ErrUnsupportedEnvelope)
	}
	for _, lanes := range []uint8{1, 2, 4} {
		p.Parallelism = lanes
		p.MemoryKiB = secretmodel.MinArgonMemoryKiB
		wantError(t, p.Validate(), nil)
	}
	password, err := secretmodel.NewSecretBytes([]byte("CANARY-PASSWORD"))
	wantError(t, err, nil)
	defer password.Destroy()
	_, err = json.Marshal(secretmodel.WrapKeyRequest{Password: password})
	wantError(t, err, domaincore.ErrSecretEncoding)
}

func FuzzArgonParameterDecoder(f *testing.F) {
	b, _ := secretmodel.DefaultArgon2idParameters().MarshalBinary()
	f.Add(b)
	f.Add([]byte{})
	f.Add([]byte("CANARY"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := secretmodel.ParseArgon2idParameters(raw)
		if err != nil {
			return
		}
		wantError(t, p.Validate(), nil)
		encoded, err := p.MarshalBinary()
		wantError(t, err, nil)
		if !bytes.Equal(raw, encoded) {
			t.Fatal("noncanonical parameters accepted")
		}
	})
}
