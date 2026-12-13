package composition

import (
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
)

func TestFixedPurposeKeyDeriverFactory(t *testing.T) {
	var factory func() keyderivation.HKDFSHA256 = newPurposeKeyDeriver
	var deriver cryptoports.PurposeKeyDeriver = factory()
	key, err := secretmodel.NewSecretBytes(make([]byte, 32)) // Public test fixture, not generated key material.
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	binding := secretmodel.DataKeyContext{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance-1"}, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1}
	derived, err := deriver.Derive(key, binding, secretmodel.PurposeDeviceAudit)
	if err != nil {
		t.Fatal(err)
	}
	defer derived.Destroy()
	if derived.Len() != secretmodel.DataKeyBytes {
		t.Fatal("production factory changed output profile")
	}
}
