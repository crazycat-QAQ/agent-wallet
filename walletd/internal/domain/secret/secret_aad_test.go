package secret_test

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"log/slog"
	"strings"
	"testing"
)

// Independent Python struct/hashlib vectors, committed as protocol fixtures.
//
//go:embed testdata/secret_aad_v1.json
var aadGolden []byte

func instanceAAD() secretmodel.SecretAAD {
	a := secretAAD()
	a.Secret.Scope.Kind = secretmodel.ScopeInstance
	a.Secret.Scope.WalletID = ""
	a.Secret.Type = secretmodel.SecretDeviceAudit
	a.KeyRef = ""
	return a
}

func wrapContext(wallet bool) secretmodel.KeyWrapContext {
	a := instanceAAD()
	if wallet {
		a = secretAAD()
	}
	return secretmodel.KeyWrapContext{Scope: a.Secret.Scope, Environment: a.Environment, NodeRole: a.NodeRole, DataKeyVersion: a.DataKeyVersion, ProtectorID: secretmodel.ProtectorPassword}
}

type encodedBinding interface {
	Bytes() ([]byte, error)
	Hash() ([32]byte, error)
}

func bindingData(t *testing.T, b encodedBinding) ([]byte, [32]byte) {
	t.Helper()
	raw, err := b.Bytes()
	wantError(t, err, nil)
	hash, err := b.Hash()
	wantError(t, err, nil)
	if hash != sha256.Sum256(raw) {
		t.Fatal("hash does not cover full encoded context")
	}
	return raw, hash
}

func TestAADGoldenVectors(t *testing.T) {
	var vectors []struct {
		Name   string
		Hex    string
		SHA256 string
	}
	wantError(t, json.Unmarshal(aadGolden, &vectors), nil)
	if len(vectors) != 6 {
		t.Fatal("incomplete golden catalogue")
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			var b encodedBinding
			var err error
			switch v.Name {
			case "instance-secret":
				b, err = secretmodel.BuildInstanceSecretAAD(instanceAAD())
			case "wallet-seed":
				b, err = secretmodel.BuildWalletSecretAAD(secretAAD())
			case "wallet-mpc":
				a := secretAAD()
				a.Secret.Type = secretmodel.SecretMPCConfig
				a.ActiveConfigID = "config-1"
				b, err = secretmodel.BuildWalletSecretAAD(a)
			case "instance-wrap":
				b, err = secretmodel.BuildInstanceKeyWrapContext(wrapContext(false))
			case "wallet-wrap":
				b, err = secretmodel.BuildWalletKeyWrapContext(wrapContext(true))
			case "wallet-max-version":
				a := secretAAD()
				a.DataKeyVersion = secretmodel.DataKeyVersion(domaincore.MaxVersion)
				b, err = secretmodel.BuildWalletSecretAAD(a)
			default:
				t.Fatal("unknown golden case")
			}
			wantError(t, err, nil)
			raw, hash := bindingData(t, b)
			if hex.EncodeToString(raw) != v.Hex || hex.EncodeToString(hash[:]) != v.SHA256 {
				t.Fatal("AAD v1 protocol bytes changed")
			}
		})
	}
}

func TestEverySecretBindingFieldChangesEncoding(t *testing.T) {
	common := map[string]func(*secretmodel.SecretAAD){
		"environment": func(a *secretmodel.SecretAAD) { a.Environment = "production" },
		"instance":    func(a *secretmodel.SecretAAD) { a.Secret.Scope.InstanceID = "instance-2" },
		"role":        func(a *secretmodel.SecretAAD) { a.NodeRole = domaincore.RolePolicy },
		"logical-key": func(a *secretmodel.SecretAAD) { a.Secret.LogicalKey = "second" },
		"key-version": func(a *secretmodel.SecretAAD) { a.DataKeyVersion = 2 },
	}
	for _, wallet := range []bool{false, true} {
		a := instanceAAD()
		build := secretmodel.BuildInstanceSecretAAD
		changes := map[string]func(*secretmodel.SecretAAD){}
		for k, v := range common {
			changes[k] = v
		}
		if wallet {
			a = secretAAD()
			build = secretmodel.BuildWalletSecretAAD
			changes["wallet"] = func(a *secretmodel.SecretAAD) { a.Secret.Scope.WalletID = "wallet-2" }
			changes["key-ref"] = func(a *secretmodel.SecretAAD) { a.KeyRef = "key-2" }
			changes["type-and-purpose"] = func(a *secretmodel.SecretAAD) { a.Secret.Type = secretmodel.SecretMnemonic }
		} else {
			changes["type-and-purpose"] = func(a *secretmodel.SecretAAD) { a.Secret.Type = secretmodel.SecretMTLS }
		}
		base, err := build(a)
		wantError(t, err, nil)
		raw, hash := bindingData(t, base)
		for name, change := range changes {
			t.Run(fmt.Sprintf("wallet=%t/%s", wallet, name), func(t *testing.T) {
				next := a
				change(&next)
				b, err := build(next)
				wantError(t, err, nil)
				nextRaw, nextHash := bindingData(t, b)
				if bytes.Equal(raw, nextRaw) || hash == nextHash {
					t.Fatal("field omitted from binding")
				}
			})
		}
		// Unsupported envelope versions are rejected, not silently normalized.
		a.EnvelopeVersion = 2
		b, err := build(a)
		wantError(t, err, domaincore.ErrUnsupportedEnvelope)
		_, err = b.Bytes()
		wantError(t, err, domaincore.ErrInvalidArgument)
	}
	a := secretAAD()
	a.Secret.Type = secretmodel.SecretMPCConfig
	a.ActiveConfigID = "config-1"
	b, err := secretmodel.BuildWalletSecretAAD(a)
	wantError(t, err, nil)
	_, first := bindingData(t, b)
	a.ActiveConfigID = "config-2"
	b, err = secretmodel.BuildWalletSecretAAD(a)
	wantError(t, err, nil)
	_, second := bindingData(t, b)
	if first == second {
		t.Fatal("MPC config identity was omitted")
	}
}

func TestKeyWrapBindingAndRewrapSeparation(t *testing.T) {
	for _, wallet := range []bool{false, true} {
		c := wrapContext(wallet)
		build := secretmodel.BuildInstanceKeyWrapContext
		if wallet {
			build = secretmodel.BuildWalletKeyWrapContext
		}
		base, err := build(c)
		wantError(t, err, nil)
		raw, hash := bindingData(t, base)
		changes := []func(*secretmodel.KeyWrapContext){
			func(c *secretmodel.KeyWrapContext) { c.Environment = "production" },
			func(c *secretmodel.KeyWrapContext) { c.Scope.InstanceID = "instance-2" },
			func(c *secretmodel.KeyWrapContext) { c.NodeRole = domaincore.RolePolicy },
			func(c *secretmodel.KeyWrapContext) { c.DataKeyVersion = 2 },
			func(c *secretmodel.KeyWrapContext) { c.ProtectorID = "vault-transit" },
		}
		if wallet {
			changes = append(changes, func(c *secretmodel.KeyWrapContext) { c.Scope.WalletID = "wallet-2" })
		}
		for _, change := range changes {
			next := c
			change(&next)
			b, err := build(next)
			wantError(t, err, nil)
			other, h := bindingData(t, b)
			if bytes.Equal(raw, other) || hash == h {
				t.Fatal("wrapper binding field omitted")
			}
		}
	}
	a := secretAAD()
	secretBefore, err := secretmodel.BuildWalletSecretAAD(a)
	wantError(t, err, nil)
	c := wrapContext(true)
	wrapBefore, err := secretmodel.BuildWalletKeyWrapContext(c)
	wantError(t, err, nil)
	c.ProtectorID = "vault-transit" // Context encoding is not provider implementation.
	wrapAfter, err := secretmodel.BuildWalletKeyWrapContext(c)
	wantError(t, err, nil)
	secretAfter, err := secretmodel.BuildWalletSecretAAD(a)
	wantError(t, err, nil)
	s1, _ := bindingData(t, secretBefore)
	s2, _ := bindingData(t, secretAfter)
	w1, _ := bindingData(t, wrapBefore)
	w2, _ := bindingData(t, wrapAfter)
	if !bytes.Equal(s1, s2) || bytes.Equal(w1, w2) || bytes.Equal(s1, w1) {
		t.Fatal("secret and wrapper contexts conflated")
	}
}

func TestAADRejectsWrongScopeAndInvalidFields(t *testing.T) {
	_, err := secretmodel.BuildInstanceSecretAAD(secretAAD())
	wantError(t, err, domaincore.ErrScopeMismatch)
	_, err = secretmodel.BuildWalletSecretAAD(instanceAAD())
	wantError(t, err, domaincore.ErrScopeMismatch)
	_, err = secretmodel.BuildInstanceKeyWrapContext(wrapContext(true))
	wantError(t, err, domaincore.ErrScopeMismatch)
	_, err = secretmodel.BuildWalletKeyWrapContext(wrapContext(false))
	wantError(t, err, domaincore.ErrScopeMismatch)
	for _, change := range []func(*secretmodel.SecretAAD){
		func(a *secretmodel.SecretAAD) { a.Environment = "bad/SECRET-CANARY" },
		func(a *secretmodel.SecretAAD) { a.Secret.Scope.WalletID = "" },
		func(a *secretmodel.SecretAAD) { a.Secret.LogicalKey = "" },
		func(a *secretmodel.SecretAAD) { a.ActiveConfigID = "unexpected" },
		func(a *secretmodel.SecretAAD) { a.DataKeyVersion = 0 },
		func(a *secretmodel.SecretAAD) {
			a.DataKeyVersion = secretmodel.DataKeyVersion(domaincore.MaxVersion) + 1
		},
	} {
		a := secretAAD()
		change(&a)
		b, err := secretmodel.BuildWalletSecretAAD(a)
		wantError(t, err, domaincore.ErrInvalidArgument)
		if strings.Contains(err.Error(), "CANARY") {
			t.Fatal("input leaked")
		}
		_, err = b.Hash()
		wantError(t, err, domaincore.ErrInvalidArgument)
	}
	a := instanceAAD()
	a.Secret.Scope.WalletID = "invented-wallet"
	_, err = secretmodel.BuildInstanceSecretAAD(a)
	wantError(t, err, domaincore.ErrInvalidArgument)
	c := wrapContext(true)
	c.ProtectorID = "bad/SECRET-CANARY"
	b, err := secretmodel.BuildWalletKeyWrapContext(c)
	wantError(t, err, domaincore.ErrInvalidArgument)
	_, err = b.Bytes()
	wantError(t, err, domaincore.ErrInvalidArgument)
}

func TestEncodedAADIsImmutableAndHasNoRawInputConstructor(t *testing.T) {
	a := secretAAD()
	a.Secret.Scope.WalletID = "CANARY-wallet"
	b, err := secretmodel.BuildWalletSecretAAD(a)
	wantError(t, err, nil)
	c, err := secretmodel.BuildWalletKeyWrapContext(wrapContext(true))
	wantError(t, err, nil)
	for _, binding := range []encodedBinding{b, c} {
		raw, hash := bindingData(t, binding)
		raw[0] ^= 255
		next, nextHash := bindingData(t, binding)
		if bytes.Equal(raw, next) || nextHash != hash {
			t.Fatal("returned bytes alias canonical state")
		}
	}
	for _, zero := range []encodedBinding{secretmodel.EncodedSecretAAD{}, secretmodel.EncodedKeyWrapContext{}} {
		raw, err := zero.Bytes()
		wantError(t, err, domaincore.ErrInvalidArgument)
		if raw != nil {
			t.Fatal("zero value produced bytes")
		}
		hash, err := zero.Hash()
		wantError(t, err, domaincore.ErrInvalidArgument)
		if hash != [32]byte{} {
			t.Fatal("zero value hashed as empty valid context")
		}
	}
	if strings.Contains(fmt.Sprintf("%#v", b), "CANARY") {
		t.Fatal("binding exposed in formatting")
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("binding", "contexts", []secretmodel.EncodedSecretAAD{b})
	if strings.Contains(log.String(), "CANARY") {
		t.Fatal("binding exposed in container log")
	}
	_, err = json.Marshal(b)
	wantError(t, err, domaincore.ErrSecretEncoding)
	var fabricated secretmodel.EncodedSecretAAD
	wantError(t, json.Unmarshal([]byte(`{"data":"fabricated"}`), &fabricated), domaincore.ErrSecretEncoding)
	_, err = fabricated.Bytes()
	wantError(t, err, domaincore.ErrInvalidArgument)
}

func FuzzSecretAADFraming(f *testing.F) {
	f.Add("instance-1", "wallet-1")
	f.Add("a:b", "c")
	f.Add("a", "b:c")
	f.Add("", "bad/input")
	f.Fuzz(func(t *testing.T, left, right string) {
		a := secretAAD()
		a.Secret.Scope.InstanceID = domaincore.InstanceID(left + ":x")
		a.Secret.Scope.WalletID = domaincore.WalletID(right)
		b := a
		b.Secret.Scope.InstanceID = domaincore.InstanceID(left)
		b.Secret.Scope.WalletID = domaincore.WalletID("x:" + right)
		one, e1 := secretmodel.BuildWalletSecretAAD(a)
		two, e2 := secretmodel.BuildWalletSecretAAD(b)
		if e1 != nil || e2 != nil {
			return
		}
		r1, _ := bindingData(t, one)
		r2, _ := bindingData(t, two)
		// Delimiter concatenation would encode both as left + ":x:" + right.
		if bytes.Equal(r1, r2) {
			t.Fatal("ambiguous field boundary")
		}
		again, err := secretmodel.BuildWalletSecretAAD(a)
		wantError(t, err, nil)
		r3, _ := bindingData(t, again)
		if !bytes.Equal(r1, r3) {
			t.Fatal("non-deterministic AAD")
		}
	})
}
