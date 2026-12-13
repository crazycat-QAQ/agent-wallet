package localhd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type recoveryVector struct {
	ID         string `json:"id"`
	EntropyHex string `json:"entropy_hex"`
	Passphrase string `json:"passphrase"`
	RandomHex  string `json:"random_hex"`
	KeyHex     string `json:"recovery_key_hex"`
	SeedHex    string `json:"seed_hex"`
	PublicHex  string `json:"public_key_hex"`
	ChainHex   string `json:"chain_code_hex"`
	PackageHex string `json:"package_hex"`
}

func recoveryVectors(t testing.TB) []recoveryVector {
	t.Helper()
	raw, e := os.ReadFile("testdata/recovery/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != "71e8ec8795c75422622b3904e4a8d11087ac773561d3cd05ad308a5a57621839" {
		t.Fatal("fixed recovery answers changed")
	}
	var rows []recoveryVector
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 2 {
		t.Fatal("invalid fixed recovery corpus")
	}
	return rows
}
func recoverySecret(t testing.TB, raw []byte) secretmodel.SecretBytes {
	t.Helper()
	v, e := secretmodel.NewSecretBytes(raw)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(v.Destroy)
	return v
}
func recoveryInputs(t testing.TB, row recoveryVector) (walletmodel.LocalHDBackupIdentity, walletmodel.ImportedMnemonicMaterial, secretmodel.SecretBytes) {
	t.Helper()
	i := walletmodel.LocalHDBackupIdentity{Binding: hdBinding(), Environment: "test", BackendID: walletmodel.LocalHDBackendID, Root: walletmodel.LocalHDRootIdentity{Curve: walletmodel.LocalHDCurve}, Encoding: walletmodel.MnemonicFormat{Wordlist: walletmodel.BIP39EnglishWordlist, Version: 1}, HasPassphrase: row.Passphrase != ""}
	copy(i.Root.PublicKey[:], decodePublicHex(t, row.PublicHex))
	copy(i.Root.ChainCode[:], decodePublicHex(t, row.ChainHex))
	m := walletmodel.ImportedMnemonicMaterial{Encoding: i.Encoding, Seed: recoverySecret(t, decodePublicHex(t, row.SeedHex)), Entropy: recoverySecret(t, decodePublicHex(t, row.EntropyHex))}
	if i.HasPassphrase {
		p := recoverySecret(t, []byte(row.Passphrase))
		m.Passphrase = &p
	}
	return i, m, recoverySecret(t, decodePublicHex(t, row.KeyHex))
}

type recoveryEntropy struct {
	raw      []byte
	retained []byte
	fail     string
}

func (e *recoveryEntropy) Read(out []byte) (int, error) {
	e.retained = out
	copy(out, e.raw)
	switch e.fail {
	case "short":
		return len(out) - 1, nil
	case "error":
		return len(out), errors.New("PRIVATE-CANARY")
	case "panic":
		panic("PRIVATE-CANARY")
	}
	return len(out), nil
}
func recoveryFixtureEngine(row recoveryVector) recoveryEngine {
	raw, _ := hex.DecodeString(row.RandomHex)
	return recoveryEngine{entropy: &recoveryEntropy{raw: raw}, now: func() time.Time { return time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC) }}
}
func assertRecoverySecret(t testing.TB, got secretmodel.SecretBytes, expected []byte) {
	t.Helper()
	if e := got.Use(func(raw []byte) error {
		if !bytes.Equal(raw, expected) {
			t.Fatal("recovered material differs")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestIndependentRecoveryEnvelopeVectors(t *testing.T) {
	for _, row := range recoveryVectors(t) {
		t.Run(row.ID, func(t *testing.T) {
			i, m, key := recoveryInputs(t, row)
			engine := recoveryFixtureEngine(row)
			pkg, e := engine.seal(context.Background(), i, m, key)
			if e != nil || !bytes.Equal(pkg.Bytes(), decodePublicHex(t, row.PackageHex)) {
				t.Fatal("backup differs from independent wire/AEAD answer", e)
			}
			if !bytes.Equal(engine.entropy.(*recoveryEntropy).retained, make([]byte, 128)) {
				t.Fatal("owned random DEK buffer retained")
			}
			codec := SeedRecoveryPackageCodec{}
			metadata, e := codec.Inspect(context.Background(), pkg)
			if e != nil || metadata.Identity != i || metadata.Validate() != nil {
				t.Fatal("metadata differs", e)
			}
			opened, e := codec.Open(context.Background(), pkg, i, key)
			defer clearRecoveryMaterial(opened)
			if e != nil {
				t.Fatal(e)
			}
			assertRecoverySecret(t, opened.Seed, decodePublicHex(t, row.SeedHex))
			assertRecoverySecret(t, opened.Entropy, decodePublicHex(t, row.EntropyHex))
			if i.HasPassphrase {
				if opened.Passphrase == nil {
					t.Fatal("passphrase missing")
				}
				assertRecoverySecret(t, *opened.Passphrase, []byte(row.Passphrase))
			} else if opened.Passphrase != nil {
				t.Fatal("invented passphrase")
			}
			copyRaw := pkg.Bytes()
			copyRaw[0] ^= 1
			if bytes.Equal(copyRaw, pkg.Bytes()) {
				t.Fatal("ciphertext alias escaped")
			}
			input := pkg.Bytes()
			copyPkg, e := walletmodel.NewLocalHDRecoveryPackage(input)
			if e != nil {
				t.Fatal(e)
			}
			input[0] ^= 1
			if !bytes.Equal(copyPkg.Bytes(), pkg.Bytes()) {
				t.Fatal("package retained caller buffer")
			}
			if m.Seed.Len() != 64 || key.Len() != 32 {
				t.Fatal("codec destroyed borrowed inputs")
			}
		})
	}
}

func TestRecoveryPackageAuthenticatesEveryByteAndExactFraming(t *testing.T) {
	row := recoveryVectors(t)[1]
	i, _, key := recoveryInputs(t, row)
	original := decodePublicHex(t, row.PackageHex)
	codec := SeedRecoveryPackageCodec{}
	check := func(raw []byte) {
		pkg, e := walletmodel.NewLocalHDRecoveryPackage(raw)
		if e != nil {
			return
		}
		m, e := codec.Open(context.Background(), pkg, i, key)
		if e == nil || m.Seed.Len() != 0 || m.Entropy.Len() != 0 || m.Passphrase != nil {
			clearRecoveryMaterial(m)
			t.Fatal("unauthenticated or partial material escaped")
		}
	}
	for index := range original {
		raw := bytes.Clone(original)
		raw[index] ^= 1
		check(raw)
	}
	for n := 0; n < len(original); n++ {
		check(original[:n])
	}
	check(append(bytes.Clone(original), 0))
	if _, e := walletmodel.NewLocalHDRecoveryPackage(make([]byte, walletmodel.MaxLocalHDRecoveryPackageBytes+1)); e == nil {
		t.Fatal("unbounded package accepted")
	}
	pkg, e := walletmodel.NewLocalHDRecoveryPackage(original)
	if e != nil {
		t.Fatal(e)
	}
	wrong := recoverySecret(t, bytes.Repeat([]byte{9}, 32))
	if m, e := codec.Open(context.Background(), pkg, i, wrong); e == nil || m.Seed.Len() != 0 {
		clearRecoveryMaterial(m)
		t.Fatal("wrong recovery key worked")
	}
	for _, mutate := range []func(*walletmodel.LocalHDBackupIdentity){func(v *walletmodel.LocalHDBackupIdentity) { v.Binding.Ref.WalletID = "other" }, func(v *walletmodel.LocalHDBackupIdentity) { v.Binding.Ref.InstanceID = "other" }, func(v *walletmodel.LocalHDBackupIdentity) { v.Binding.KeyRef = "other" }, func(v *walletmodel.LocalHDBackupIdentity) { v.Environment = "other" }, func(v *walletmodel.LocalHDBackupIdentity) { v.Root.ChainCode[0] ^= 1 }, func(v *walletmodel.LocalHDBackupIdentity) { v.Root.PublicKey[1] ^= 1 }, func(v *walletmodel.LocalHDBackupIdentity) { v.HasPassphrase = false }} {
		expected := i
		mutate(&expected)
		if m, e := codec.Open(context.Background(), pkg, expected, key); e == nil || m.Seed.Len() != 0 {
			clearRecoveryMaterial(m)
			t.Fatal("wrong ownership accepted")
		}
	}
}

func TestRecoveryEntropyErrorsContextsAndOwnedCleanup(t *testing.T) {
	row := recoveryVectors(t)[0]
	i, m, key := recoveryInputs(t, row)
	for _, mode := range []string{"short", "error", "panic"} {
		reader := &recoveryEntropy{raw: bytes.Repeat([]byte{91}, 128), fail: mode}
		engine := recoveryEngine{entropy: reader, now: time.Now}
		pkg, e := engine.seal(context.Background(), i, m, key)
		if e == nil || pkg.Len() != 0 || bytes.Contains([]byte(e.Error()), []byte("CANARY")) {
			t.Fatal("entropy failure produced backup", e)
		}
		if !bytes.Equal(reader.retained, make([]byte, len(reader.retained))) {
			t.Fatal("failed random buffer not cleared")
		}
		k, e := engine.generateKey(context.Background())
		if e == nil || k.Len() != 0 {
			t.Fatal("failed entropy produced recovery key")
		}
	}
	codec := SeedRecoveryPackageCodec{}
	c, cancel := context.WithCancel(context.Background())
	cancel()
	if pkg, e := codec.Seal(c, i, m, key); e != context.Canceled || pkg.Len() != 0 {
		t.Fatal("canceled seal succeeded")
	}
	if _, e := codec.Inspect(nil, walletmodel.LocalHDRecoveryPackage{}); e != domaincore.ErrInvalidArgument {
		t.Fatal("nil inspect context")
	}
	if p, e := codec.Open(nil, walletmodel.LocalHDRecoveryPackage{}, i, key); e != domaincore.ErrInvalidArgument || p.Seed.Len() != 0 {
		t.Fatal("nil open context")
	}
	if k, e := codec.GenerateKey(c); e != context.Canceled || k.Len() != 0 {
		t.Fatal("canceled key generated")
	}
	k, e := codec.GenerateKey(context.Background())
	defer k.Destroy()
	if e != nil || k.Len() != 32 {
		t.Fatal("CSPRNG recovery key unavailable", e)
	}
	if fmt.Sprintf("%#v", walletmodel.LocalHDRecoveryPackage{}) != "[ENCRYPTED RECOVERY PACKAGE]" {
		t.Fatal("package logging changed")
	}
}

func FuzzRecoveryPackageAuthentication(f *testing.F) {
	row := recoveryVectors(f)[1]
	identity, _, key := recoveryInputs(f, row)
	gold := decodePublicHex(f, row.PackageHex)
	f.Add(gold)
	f.Add([]byte{})
	f.Add([]byte("walletd/local-hd/recovery"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		pkg, e := walletmodel.NewLocalHDRecoveryPackage(raw)
		if e != nil {
			return
		}
		m, e := (SeedRecoveryPackageCodec{}).Open(context.Background(), pkg, identity, key)
		defer clearRecoveryMaterial(m)
		if e == nil {
			if !bytes.Equal(raw, gold) {
				t.Fatal("modified fixture authenticated")
			}
			assertRecoverySecret(t, m.Seed, decodePublicHex(t, row.SeedHex))
		} else if m.Seed.Len() != 0 || m.Entropy.Len() != 0 || m.Passphrase != nil {
			t.Fatal("error returned plaintext")
		}
	})
}
