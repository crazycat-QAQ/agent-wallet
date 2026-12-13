package composition

import (
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func TestCanonicalCodecFactoryFailsClosedOnInvalidMessage(t *testing.T) {
	c, err := newCanonicalCodec()
	if err != nil || c == nil {
		t.Fatalf("factory: %v", err)
	}
	if b, err := c.EncodeAgentRequest(identitymodel.AgentRequest{}); b != nil || err != domaincore.ErrInvalidArgument {
		t.Fatal("invalid message encoded")
	}
	if h, err := c.HashOwnerCommand(identitymodel.OwnerCommand{}); h != (identitymodel.MessageDigest{}) || err != domaincore.ErrInvalidArgument {
		t.Fatal("invalid message hashed")
	}
	if v, err := c.DecodeSignedPeerEnvelope([]byte{0xa0}); v != (identitymodel.SignedPeerEnvelope{}) || err != domaincore.ErrInvalidMessageEncoding {
		t.Fatal("invalid wire admitted")
	}
}
