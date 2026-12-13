package identity

import (
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"testing"
	"time"
)

func credentialRecordFixture() domaincore.RecordVersion {
	at := time.Date(2026, 10, 19, 0, 0, 0, 1, time.UTC)
	return domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}
}

func TestCredentialGenerationAndCASAreIndependent(t *testing.T) {
	key := CredentialKey{PublicKey: IdentityPublicKey{1}}
	key.KeyID = IdentityKeyID(key.PublicKey)
	v := OwnerCredential{Ref: OwnerCredentialRef{InstanceID: "instance", CredentialVersion: 7}, Key: key, Status: CredentialActive, RecordVersion: credentialRecordFixture()}
	if err := v.ValidateCreate(); err != nil {
		t.Fatal(err)
	}
	next := v
	next.Status = CredentialRevoked
	next.Version++
	next.UpdatedAt = next.UpdatedAt.Add(time.Nanosecond)
	if err := v.ValidateUpdate(1, next); err != nil {
		t.Fatal(err)
	}
	if next.Ref.CredentialVersion != 7 || next.Version != 2 {
		t.Fatal("credential generation changed during status CAS")
	}
	if !errors.Is(v.ValidateUpdate(2, next), domaincore.ErrVersionConflict) {
		t.Fatal("stale CAS accepted")
	}
	changed := next
	changed.Key.PublicKey[0] = 2
	changed.Key.KeyID = IdentityKeyID(changed.Key.PublicKey)
	if !errors.Is(v.ValidateUpdate(1, changed), domaincore.ErrImmutableField) {
		t.Fatal("same-generation key replacement")
	}
	resume := next
	resume.Status = CredentialActive
	resume.Version++
	resume.UpdatedAt = resume.UpdatedAt.Add(time.Nanosecond)
	if !errors.Is(next.ValidateUpdate(2, resume), domaincore.ErrInvalidTransition) {
		t.Fatal("revoked key reactivated")
	}
}

func TestCredentialRejectsMalformedScopesAndForeignSecretReferences(t *testing.T) {
	key := CredentialKey{PublicKey: IdentityPublicKey{1}}
	key.KeyID = IdentityKeyID(key.PublicKey)
	a := AgentCredential{Ref: AgentCredentialRef{Wallet: domaincore.WalletRef{InstanceID: "instance", WalletID: "wallet"}, AgentID: "agent", CredentialVersion: 1}, BindingVersion: 1, Key: key, Scopes: []string{"transaction.confirm", "wallet.read"}, Status: CredentialCandidate, RecordVersion: credentialRecordFixture()}
	if err := a.ValidateCreate(); err != nil {
		t.Fatal(err)
	}
	for _, scopes := range [][]string{nil, {}, {"wallet.read", "transaction.confirm"}, {"wallet.read", "wallet.read"}, {"owner.rotate"}, {"policy.write"}, {"wallet.restore"}, {"wallet.unlock"}, {"transaction.\x00"}, {"Transaction.confirm"}} {
		changed := a
		changed.Scopes = scopes
		if changed.Validate() == nil {
			t.Fatal("unsafe Agent scopes", scopes)
		}
	}
	clone := a.Clone()
	clone.Scopes[0] = "events.read"
	if a.Scopes[0] != "transaction.confirm" {
		t.Fatal("shared scopes")
	}
	d := DeviceCredential{Ref: DeviceCredentialRef{DeviceSubjectRef: DeviceSubjectRef{InstanceID: "instance", DeviceID: "device"}, CredentialVersion: 1}, SubjectInstanceID: "peer", NodeRole: domaincore.RolePolicy, Key: key, Status: CredentialActive, RecordVersion: credentialRecordFixture()}
	if err := d.ValidateCreate(); err != nil {
		t.Fatal(err)
	}
	d.SecretRef = secretmodel.SecretKey{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance"}, Type: secretmodel.SecretDeviceAudit, LogicalKey: "seed"}
	d.SecretVersion = 1
	if !errors.Is(d.Validate(), domaincore.ErrScopeMismatch) {
		t.Fatal("peer acquired local private reference")
	}
	d.SubjectInstanceID = "instance"
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	d.SecretRef.Scope.InstanceID = "other"
	if !errors.Is(d.Validate(), domaincore.ErrScopeMismatch) {
		t.Fatal("foreign secret")
	}
	key.KeyID[0] ^= 1
	if key.Validate() == nil {
		t.Fatal("public/key ID mismatch")
	}
}
