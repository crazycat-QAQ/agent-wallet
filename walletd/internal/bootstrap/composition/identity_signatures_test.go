package composition

import (
	"context"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

func TestFixedIdentitySignatureFactory(t *testing.T) {
	a, err := newIdentitySignatures()
	if err != nil || a == nil {
		t.Fatalf("factory: %v", err)
	}
	if key, err := a.ParsePublicKey(make([]byte, 32)); key != (identitymodel.IdentityPublicKey{}) || err != domaincore.ErrInvalidIdentityPublicKey {
		t.Fatal("factory accepted weak key")
	}
	if result, err := a.SignPeerEnvelope(context.Background(), secretmodel.SecretBytes{}, identitymodel.PeerEnvelope{}); result != (identitymodel.SignedPeerEnvelope{}) || err != domaincore.ErrInvalidArgument {
		t.Fatal("factory admitted invalid signing request")
	}
}
