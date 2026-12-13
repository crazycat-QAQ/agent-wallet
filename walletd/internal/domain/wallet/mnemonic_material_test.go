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

func TestGeneratedMnemonicMaterialRedactionAndSharedDestruction(t *testing.T) {
	const canary = "PRIVATE-MNEMONIC-MATERIAL-CANARY"
	newSecret := func(label string) secretmodel.SecretBytes {
		secret, err := secretmodel.NewSecretBytes([]byte(canary + label))
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	material := walletmodel.GeneratedMnemonicMaterial{Entropy: newSecret("entropy"), Mnemonic: newSecret("mnemonic"), Seed: newSecret("seed")}
	defer material.Destroy()
	for _, value := range []any{material, &material, []walletmodel.GeneratedMnemonicMaterial{material}, map[string]walletmodel.GeneratedMnemonicMaterial{"material": material}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(verb, value), canary) {
				t.Fatal("generated material formatting exposed plaintext")
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("generated material was JSON encoded")
		}
		var encoded bytes.Buffer
		if err := gob.NewEncoder(&encoded).Encode(value); err == nil {
			t.Fatal("generated material was Gob encoded")
		}
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("probe", "material", material)
	if strings.Contains(logged.String(), canary) {
		t.Fatal("generated material leaked into structured logs")
	}
	if _, err := material.MarshalText(); err != domaincore.ErrSecretEncoding {
		t.Fatal("text encoding was allowed")
	}
	if _, err := material.MarshalBinary(); err != domaincore.ErrSecretEncoding {
		t.Fatal("binary encoding was allowed")
	}
	copy := material
	copy.Destroy()
	for _, secret := range []secretmodel.SecretBytes{material.Entropy, material.Mnemonic, material.Seed} {
		if err := secret.Use(func([]byte) error { t.Fatal("destroyed copied material was reused"); return nil }); err != domaincore.ErrSecretDestroyed {
			t.Fatal("destroying a copy did not revoke all secret references")
		}
	}
}
