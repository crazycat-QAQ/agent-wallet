package identity

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"testing"
	"time"
)

func TestReplayProofAndIdentityBoundaries(t *testing.T) {
	for _, p := range []struct {
		kind  PrincipalType
		proof ReplayProof
		valid bool
	}{
		{PrincipalAgent, ReplayProof{MessageID: "m", SessionID: "s", Sequence: 1}, true},
		{PrincipalDevice, ReplayProof{MessageID: "m", SessionID: "s", Sequence: 1}, true},
		{PrincipalOwner, ReplayProof{MessageID: "m", Sequence: 1}, true},
		{PrincipalOwner, ReplayProof{MessageID: "m", Sequence: 2, PreviousCommandHash: MessageDigest{1}}, true},
		{PrincipalAgent, ReplayProof{MessageID: "m", Sequence: 1}, false},
		{PrincipalDevice, ReplayProof{MessageID: "m", SessionID: "s", Sequence: 1, PreviousCommandHash: MessageDigest{1}}, false},
		{PrincipalOwner, ReplayProof{MessageID: "m", SessionID: "s", Sequence: 2, PreviousCommandHash: MessageDigest{1}}, false},
		{PrincipalOwner, ReplayProof{MessageID: "m", Sequence: 1, PreviousCommandHash: MessageDigest{1}}, false},
		{PrincipalOwner, ReplayProof{MessageID: "m", Sequence: 2}, false},
		{PrincipalAgent, ReplayProof{MessageID: "m", SessionID: "s", Sequence: domaincore.MaxVersion + 1}, false},
	} {
		if (p.proof.Validate(p.kind) == nil) != p.valid {
			t.Fatal("session/owner proof shape confused")
		}
	}
	for _, s := range []ReplaySubject{
		{InstanceID: "i", Kind: PrincipalAgent, PrincipalID: "a", CredentialVersion: 1},
		{InstanceID: "i", WalletID: "w", Kind: PrincipalOwner, PrincipalID: "i", CredentialVersion: 1},
		{InstanceID: "i", Kind: PrincipalOwner, PrincipalID: "different", CredentialVersion: 1},
		{InstanceID: "i", WalletID: "w", Kind: PrincipalDevice, PrincipalID: "d", CredentialVersion: 1},
	} {
		if s.Validate() == nil {
			t.Fatal("ambiguous replay subject accepted")
		}
	}
	if !domaincore.ErrReplayDetected.Valid() || !domaincore.ErrReplayUnavailable.Valid() {
		t.Fatal("unstable replay errors")
	}
}

func TestAuthenticatedOperationScopeRetainsLegacyRestrictions(t *testing.T) {
	at := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	op := storagemodel.OperationRecord{Ref: domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: "i", WalletID: "w"}, OperationID: "o"}, Kind: domaincore.OperationAuthenticatedRequest, State: domaincore.OperationPending, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}}
	if op.ValidateCreate() != nil {
		t.Fatal("authenticated wallet operation rejected")
	}
	for _, kind := range []domaincore.OperationKind{domaincore.OperationInstanceInit, domaincore.OperationWalletCreate} {
		op.Kind = kind
		if op.ValidateCreate() == nil {
			t.Fatal("legacy instance operation expanded to wallet scope")
		}
	}
}
