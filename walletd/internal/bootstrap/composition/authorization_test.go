package composition

import (
	"context"
	"errors"
	"testing"

	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func TestAPIAuthorizerFactoryRequiresFixedInstanceRoleAndIdentity(t *testing.T) {
	if _, e := NewAPIAuthorizer(nil, "instance-1", startupconfig.Config{NodeRole: domaincore.RoleLocal}); !errors.Is(e, domaincore.ErrInvalidArgument) {
		t.Fatal("nil storage accepted")
	}
	for _, tc := range []struct {
		id   domaincore.InstanceID
		role domaincore.NodeRole
	}{{"", domaincore.RoleLocal}, {"instance-1", ""}, {"instance-1", "admin"}} {
		if _, e := NewAPIAuthorizer(unusedKeyStore{}, tc.id, startupconfig.Config{NodeRole: tc.role}); !errors.Is(e, domaincore.ErrInvalidArgument) {
			t.Fatal("invalid instance/role accepted")
		}
	}
	s, e := NewAPIAuthorizer(unusedKeyStore{}, "instance-1", startupconfig.Config{NodeRole: domaincore.RoleLocal})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Authorize(context.Background(), nil, identitymodel.ActionWalletRead, identitymodel.MessageResource{Kind: identitymodel.ResourceWallet, InstanceID: "instance-1", WalletID: "w"}); !errors.Is(e, domaincore.ErrAuthorizationDenied) {
		t.Fatal("unverified identity reached storage")
	}
}
