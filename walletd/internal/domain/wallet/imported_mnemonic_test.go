package wallet_test

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"log/slog"
	"strings"
	"testing"
)

func TestImportedMnemonicMaterialSafety(t *testing.T) {
	const canary = "IMPORTED-PRIVATE-MATERIAL-CANARY"
	makeSecret := func() secretmodel.SecretBytes {
		secret, err := secretmodel.NewSecretBytes([]byte(canary))
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	pass := makeSecret()
	material := walletmodel.ImportedMnemonicMaterial{Entropy: makeSecret(), Mnemonic: makeSecret(), Seed: makeSecret(), Passphrase: &pass}
	defer material.Destroy()
	for _, value := range []any{material, &material, []walletmodel.ImportedMnemonicMaterial{material}, map[string]walletmodel.ImportedMnemonicMaterial{"material": material}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(verb, value), canary) {
				t.Fatal("imported material formatting leaked plaintext")
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("imported material JSON encoded")
		}
		var encoded bytes.Buffer
		if err := gob.NewEncoder(&encoded).Encode(value); err == nil {
			t.Fatal("imported material Gob encoded")
		}
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("probe", "material", material)
	if strings.Contains(logged.String(), canary) {
		t.Fatal("imported material logged plaintext")
	}
	if _, err := material.MarshalText(); err != domaincore.ErrSecretEncoding {
		t.Fatal("text encoded")
	}
	if _, err := material.MarshalBinary(); err != domaincore.ErrSecretEncoding {
		t.Fatal("binary encoded")
	}
	copy := material
	copy.Destroy()
	for _, secret := range []secretmodel.SecretBytes{material.Entropy, material.Mnemonic, material.Seed, *material.Passphrase} {
		if err := secret.Use(func([]byte) error { t.Fatal("destroyed imported secret reused"); return nil }); err != domaincore.ErrSecretDestroyed {
			t.Fatal("copy destruction did not revoke all secrets")
		}
	}
	(walletmodel.ImportedMnemonicMaterial{}).Destroy()
}
