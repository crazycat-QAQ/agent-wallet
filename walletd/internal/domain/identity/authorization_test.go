package identity

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"testing"
)

func TestAPIPermissionCatalogIsClosedAndReturnsDetachedValues(t *testing.T) {
	for _, a := range []APIAction{"", "*", "wallet.*", "wallet.read.extra", "WALLET.READ", "wallet.read.v2", "instance.initialize", "operations.health", "peer.mpc.session", "recovery.confirm", "transaction.owner.rotate"} {
		if r, ok := a.Permission(); ok || r != (APIPermission{}) || a.Valid() {
			t.Fatal("unknown action acquired permissions")
		}
	}
	r, ok := ActionTransactionConfirm.Permission()
	if !ok || r.Principal != PrincipalAgent || r.Domain != DomainAgentRequest || r.BodyType != "transaction.confirm.v1" || r.AgentScope != "transaction.confirm" || r.ResourceKind != ResourceWallet || !r.AllowsRole(domaincore.RoleLocal) || r.AllowsRole(domaincore.RolePolicy) || r.AllowsRole("unknown") {
		t.Fatal("transaction confirmation rule widened")
	}
	r.Principal = PrincipalOwner
	r.AgentScope = "*"
	r.Policy = true
	original, _ := ActionTransactionConfirm.Permission()
	if original.Principal != PrincipalAgent || original.Policy || original.AgentScope != "transaction.confirm" {
		t.Fatal("returned permission mutates catalog")
	}
	owner, _ := ActionOwnerRotate.Permission()
	recovery, _ := ActionRecoveryStart.Permission()
	peer, _ := ActionPeerPairingClaim.Permission()
	if owner.Domain != DomainOwnerCommand || owner.ResourceKind != ResourceInstance || recovery.Domain != DomainRecoveryCommand || recovery.WalletMode != domaincore.WalletMPC2of2 || peer.Domain != DomainPeerEnvelope || peer.BodyType != "pairing.claim.v1" || peer.SenderRole != domaincore.RoleLocal || peer.Local || !peer.Policy {
		t.Fatal("owner/recovery/peer domains or directions overlap")
	}
	if !domaincore.ErrAuthorizationDenied.Valid() || !domaincore.ErrAuthorizationUnavailable.Valid() {
		t.Fatal("authorization errors are not registered")
	}
}
