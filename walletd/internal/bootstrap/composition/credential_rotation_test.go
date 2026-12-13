package composition

import (
	"errors"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func TestCredentialRotationFactoryRequiresIdentityRuntime(t *testing.T) {
	if _, e := NewCredentialRotations(nil); !errors.Is(e, domaincore.ErrIdentityUnavailable) {
		t.Fatal("rotation accepted missing runtime/revocation boundary")
	}
}
