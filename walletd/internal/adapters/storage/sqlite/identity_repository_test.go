//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
)

func credentialKeyFixture(n byte) identitymodel.CredentialKey {
	p := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32))
	defer clear(p)
	key := identitymodel.CredentialKey{PublicKey: identitymodel.IdentityPublicKey(p[32:])}
	key.KeyID = identitymodel.IdentityKeyID(key.PublicKey)
	return key
}

func credentialFixtures() (identitymodel.OwnerCredential, identitymodel.DeviceCredential, identitymodel.AgentCredential) {
	owner := identitymodel.OwnerCredential{Ref: identitymodel.OwnerCredentialRef{InstanceID: "instance-1", CredentialVersion: 1}, Key: credentialKeyFixture(11), Status: identitymodel.CredentialActive, RecordVersion: repoVersion()}
	device := identitymodel.DeviceCredential{Ref: identitymodel.DeviceCredentialRef{DeviceSubjectRef: identitymodel.DeviceSubjectRef{InstanceID: "instance-1", DeviceID: "device-peer"}, CredentialVersion: 1}, SubjectInstanceID: "peer-1", NodeRole: domaincore.RolePolicy, Key: credentialKeyFixture(12), Status: identitymodel.CredentialActive, RecordVersion: repoVersion()}
	agent := identitymodel.AgentCredential{Ref: identitymodel.AgentCredentialRef{Wallet: domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"}, AgentID: "agent-1", CredentialVersion: 1}, BindingVersion: 1, Key: credentialKeyFixture(13), Scopes: []string{"transaction.confirm", "wallet.read"}, Status: identitymodel.CredentialActive, RecordVersion: repoVersion()}
	return owner, device, agent
}

func createCredentialFixtures(t *testing.T, s *Store) {
	t.Helper()
	o, d, a := credentialFixtures()
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		if e := tx.Identity().CreateOwner(tx.Context(), o); e != nil {
			return e
		}
		if e := tx.Identity().CreateDevice(tx.Context(), d); e != nil {
			return e
		}
		return tx.Identity().CreateAgent(tx.Context(), a)
	}), nil)
}

func TestIdentityRepositoryRoundTripScopeAndDetachedValues(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedSecretParents(t, s)
	o, d, a := credentialFixtures()
	createCredentialFixtures(t, s)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	var escaped storageports.IdentityRepository
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		ctx := tx.Context()
		r := tx.Identity()
		escaped = r
		owner, e := r.GetOwner(ctx, o.Ref)
		checkError(t, e, nil)
		if owner != o {
			t.Fatal("Owner history mismatch")
		}
		owner, e = r.GetActiveOwner(ctx, o.Ref.InstanceID)
		checkError(t, e, nil)
		if owner != o {
			t.Fatal("active Owner mismatch")
		}
		device, e := r.GetDevice(ctx, d.Ref)
		checkError(t, e, nil)
		if device != d {
			t.Fatal("Device history mismatch")
		}
		device, e = r.GetActiveDevice(ctx, d.Ref.DeviceSubjectRef)
		checkError(t, e, nil)
		if device != d {
			t.Fatal("active Device mismatch")
		}
		agent, e := r.GetAgent(ctx, a.Ref)
		checkError(t, e, nil)
		if !reflect.DeepEqual(agent, a) {
			t.Fatal("Agent history mismatch")
		}
		agent.Scopes[0] = "events.read"
		fresh, e := r.GetActiveAgent(ctx, a.Ref.Wallet)
		checkError(t, e, nil)
		if !reflect.DeepEqual(fresh, a) {
			t.Fatal("shared Agent scope memory")
		}
		checkError(t, r.CreateOwner(ctx, o), domaincore.ErrAlreadyExists)
		checkError(t, r.CreateDevice(ctx, d), domaincore.ErrAlreadyExists)
		checkError(t, r.CreateAgent(ctx, a), domaincore.ErrAlreadyExists)
		wrong := o.Ref
		wrong.InstanceID = "other"
		_, e = r.GetOwner(ctx, wrong)
		checkError(t, e, domaincore.ErrScopeMismatch)
		wrongDevice := d.Ref
		wrongDevice.InstanceID = "other"
		_, e = r.GetDevice(ctx, wrongDevice)
		checkError(t, e, domaincore.ErrScopeMismatch)
		wrongAgent := a.Ref
		wrongAgent.Wallet.WalletID = "wallet-2"
		empty, e := r.GetAgent(ctx, wrongAgent)
		checkError(t, e, domaincore.ErrNotFound)
		if !reflect.DeepEqual(empty, identitymodel.AgentCredential{}) {
			t.Fatal("missing Agent leaked data")
		}
		return nil
	}), nil)
	_, err := escaped.GetOwner(context.Background(), o.Ref)
	checkError(t, err, domaincore.ErrTransactionClosed)
	_, err = escaped.GetDevice(context.Background(), d.Ref)
	checkError(t, err, domaincore.ErrTransactionClosed)
	_, err = escaped.GetAgent(context.Background(), a.Ref)
	checkError(t, err, domaincore.ErrTransactionClosed)
}

func TestActiveCredentialReadsObserveRevocationInSameTransaction(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	createCredentialFixtures(t, s)
	owner, device, _ := credentialFixtures()
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		c, r := tx.Context(), tx.Identity()
		_, err := r.GetActiveOwner(c, owner.Ref.InstanceID)
		checkError(t, err, nil)
		owner.Status = identitymodel.CredentialRevoked
		owner.RecordVersion = bump(owner.RecordVersion)
		checkError(t, r.CompareAndSetOwner(c, 1, owner), nil)
		_, err = r.GetActiveOwner(c, owner.Ref.InstanceID)
		checkError(t, err, domaincore.ErrNotFound)
		historical, err := r.GetOwner(c, owner.Ref)
		checkError(t, err, nil)
		if historical != owner {
			t.Fatal("stale Owner credential after revocation")
		}
		_, err = r.GetActiveDevice(c, device.Ref.DeviceSubjectRef)
		checkError(t, err, nil)
		device.Status = identitymodel.CredentialRevoked
		device.RecordVersion = bump(device.RecordVersion)
		checkError(t, r.CompareAndSetDevice(c, 1, device), nil)
		_, err = r.GetActiveDevice(c, device.Ref.DeviceSubjectRef)
		checkError(t, err, domaincore.ErrNotFound)
		prior, err := r.GetDevice(c, device.Ref)
		checkError(t, err, nil)
		if prior != device {
			t.Fatal("stale Device credential after revocation")
		}
		return nil
	}), nil)
}

func TestOwnerCredentialCASHistoryAndNoVersionRollback(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	o, _, _ := credentialFixtures()
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		ctx := tx.Context()
		r := tx.Identity()
		checkError(t, r.CreateOwner(ctx, o), nil)
		second := o
		second.Ref.CredentialVersion = 2
		second.Key = credentialKeyFixture(21)
		second.Status = identitymodel.CredentialCandidate
		checkError(t, r.CreateOwner(ctx, second), nil)
		gap := second
		gap.Ref.CredentialVersion = 4
		checkError(t, r.CreateOwner(ctx, gap), domaincore.ErrVersionConflict)
		modified := o
		modified.Key = second.Key
		modified.RecordVersion = bump(modified.RecordVersion)
		checkError(t, r.CompareAndSetOwner(ctx, 1, modified), domaincore.ErrImmutableField)
		o.Status = identitymodel.CredentialRevoked
		o.RecordVersion = bump(o.RecordVersion)
		checkError(t, r.CompareAndSetOwner(ctx, 1, o), nil)
		checkError(t, r.CompareAndSetOwner(ctx, 1, o), domaincore.ErrVersionConflict)
		second.Status = identitymodel.CredentialActive
		second.RecordVersion = bump(second.RecordVersion)
		checkError(t, r.CompareAndSetOwner(ctx, 1, second), nil)
		active, e := r.GetActiveOwner(ctx, "instance-1")
		checkError(t, e, nil)
		if active != second {
			t.Fatal("incorrect active generation")
		}
		old, e := r.GetOwner(ctx, identitymodel.OwnerCredentialRef{InstanceID: "instance-1", CredentialVersion: 1})
		checkError(t, e, nil)
		if old.Status != identitymodel.CredentialRevoked || old.Version != 2 {
			t.Fatal("history overwritten")
		}
		old.Status = identitymodel.CredentialActive
		old.RecordVersion = bump(old.RecordVersion)
		checkError(t, r.CompareAndSetOwner(ctx, 2, old), domaincore.ErrInvalidTransition)
		third := second
		third.Ref.CredentialVersion = 3
		third.Key = credentialKeyFixture(22)
		third.RecordVersion = repoVersion()
		checkError(t, r.CreateOwner(ctx, third), domaincore.ErrAlreadyExists)
		third.Status = identitymodel.CredentialCandidate
		checkError(t, r.CreateOwner(ctx, third), nil)
		second.Status = identitymodel.CredentialSuspended
		second.RecordVersion = bump(second.RecordVersion)
		checkError(t, r.CompareAndSetOwner(ctx, 2, second), nil)
		second.Status = identitymodel.CredentialActive
		second.RecordVersion = bump(second.RecordVersion)
		checkError(t, r.CompareAndSetOwner(ctx, 3, second), domaincore.ErrInvalidTransition)
		return nil
	}), nil)
}

func TestAgentSingleActiveBindingAndAtomicReplacement(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	_, _, a := credentialFixtures()
	second := a.Clone()
	second.Ref.AgentID = "agent-2"
	second.BindingVersion = 2
	second.Key = credentialKeyFixture(24)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		ctx := tx.Context()
		r := tx.Identity()
		checkError(t, r.CreateAgent(ctx, a), nil)
		checkError(t, r.CreateAgent(ctx, second), domaincore.ErrAlreadyExists)
		second.Status = identitymodel.CredentialCandidate
		return r.CreateAgent(ctx, second)
	}), nil)
	// Failure after revoking the old Agent must roll back the whole replacement.
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		old := a
		old.Status = identitymodel.CredentialRevoked
		old.RecordVersion = bump(old.RecordVersion)
		if e := tx.Identity().CompareAndSetAgent(tx.Context(), 1, old); e != nil {
			return e
		}
		bad := second.Clone()
		bad.Scopes = []string{"wallet.read"}
		bad.RecordVersion = bump(bad.RecordVersion)
		return tx.Identity().CompareAndSetAgent(tx.Context(), 1, bad)
	}), domaincore.ErrImmutableField)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		ctx := tx.Context()
		r := tx.Identity()
		active, e := r.GetActiveAgent(ctx, a.Ref.Wallet)
		checkError(t, e, nil)
		if active.Ref != a.Ref {
			t.Fatal("failed swap revoked old Agent")
		}
		old := a
		old.Status = identitymodel.CredentialRevoked
		old.RecordVersion = bump(old.RecordVersion)
		checkError(t, r.CompareAndSetAgent(ctx, 1, old), nil)
		second.Status = identitymodel.CredentialActive
		second.RecordVersion = bump(second.RecordVersion)
		checkError(t, r.CompareAndSetAgent(ctx, 1, second), nil)
		active, e = r.GetActiveAgent(ctx, a.Ref.Wallet)
		checkError(t, e, nil)
		if active.Ref != second.Ref || active.BindingVersion != 2 {
			t.Fatal("replacement not active")
		}
		third := a.Clone()
		third.Ref.CredentialVersion = 2
		third.BindingVersion = 1
		third.Status = identitymodel.CredentialCandidate
		checkError(t, r.CreateAgent(ctx, third), domaincore.ErrVersionConflict)
		third.BindingVersion = 3
		checkError(t, r.CreateAgent(ctx, third), nil)
		otherWallet := a.Clone()
		otherWallet.Ref.Wallet.WalletID = "wallet-2"
		otherWallet.Key = credentialKeyFixture(25)
		checkError(t, r.CreateAgent(ctx, otherWallet), nil)
		return nil
	}), nil)
}

func TestDeviceCredentialHistoryReferencesAndRoleKeySeparation(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	o, d, a := credentialFixtures()
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		ctx := tx.Context()
		r := tx.Identity()
		checkError(t, r.CreateOwner(ctx, o), nil)
		bad := d
		bad.Key = o.Key
		checkError(t, r.CreateDevice(ctx, bad), domaincore.ErrInvalidArgument)
		checkError(t, r.CreateDevice(ctx, d), nil)
		a.Key = d.Key
		checkError(t, r.CreateAgent(ctx, a), domaincore.ErrInvalidArgument)
		second := d
		second.Ref.CredentialVersion = 2
		second.Key = credentialKeyFixture(31)
		second.Status = identitymodel.CredentialCandidate
		wrong := second
		wrong.SubjectInstanceID = "another-peer"
		checkError(t, r.CreateDevice(ctx, wrong), domaincore.ErrImmutableField)
		checkError(t, r.CreateDevice(ctx, second), nil)
		d.Status = identitymodel.CredentialRevoked
		d.RecordVersion = bump(d.RecordVersion)
		checkError(t, r.CompareAndSetDevice(ctx, 1, d), nil)
		second.Status = identitymodel.CredentialActive
		second.RecordVersion = bump(second.RecordVersion)
		checkError(t, r.CompareAndSetDevice(ctx, 1, second), nil)
		active, e := r.GetActiveDevice(ctx, d.Ref.DeviceSubjectRef)
		checkError(t, e, nil)
		if active.Ref != second.Ref {
			t.Fatal("Device rotation history mismatch")
		}
		local := identitymodel.DeviceCredential{Ref: identitymodel.DeviceCredentialRef{DeviceSubjectRef: identitymodel.DeviceSubjectRef{InstanceID: "instance-1", DeviceID: "local"}, CredentialVersion: 1}, SubjectInstanceID: "instance-1", NodeRole: domaincore.RoleLocal, Key: credentialKeyFixture(32), Status: identitymodel.CredentialCandidate, SecretRef: secretmodel.SecretKey{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance-1"}, Type: secretmodel.SecretDeviceAudit, LogicalKey: "device"}, SecretVersion: 1, RecordVersion: repoVersion()}
		checkError(t, r.CreateDevice(ctx, local), domaincore.ErrNotFound)
		_, _, _, encrypted := secretFixtures(t)
		encrypted.Purpose = secretmodel.PurposeDeviceAudit
		_, e = tx.Secrets().Put(ctx, local.SecretRef, nil, encrypted)
		checkError(t, e, nil)
		checkError(t, r.CreateDevice(ctx, local), nil)
		return nil
	}), nil)
}

func TestCredentialSQLConstraintsAndCorruptReads(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	createCredentialFixtures(t, s)
	for _, q := range []string{
		"UPDATE owner_credentials SET credential_version=0", "UPDATE owner_credentials SET key_id=X'01'", "UPDATE owner_credentials SET state_version=0", "UPDATE owner_credentials SET status='UNKNOWN'", "UPDATE owner_credentials SET updated_at='bad'",
		"UPDATE device_credentials SET subject_instance_id=instance_id", "UPDATE device_credentials SET secret_version=1", "UPDATE agent_credentials SET scopes='null'", "UPDATE agent_credentials SET scopes='[]'", "UPDATE agent_credentials SET wallet_id='missing'", "UPDATE agent_credentials SET binding_version=0",
	} {
		_, err := s.db.Exec(q)
		requireConstraint(t, err)
	}
	for _, kind := range []string{"owner-key", "device-role", "agent-scope"} {
		t.Run(kind, func(t *testing.T) {
			err := s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				db := tx.(*transactionPorts).scope.tx
				_, e := db.Exec("PRAGMA ignore_check_constraints=ON")
				checkError(t, e, nil)
				defer db.Exec("PRAGMA ignore_check_constraints=OFF")
				o, d, a := credentialFixtures()
				switch kind {
				case "owner-key":
					_, e = db.Exec("UPDATE owner_credentials SET key_id=zeroblob(32)")
					checkError(t, e, nil)
					v, e := tx.Identity().GetOwner(tx.Context(), o.Ref)
					checkError(t, e, domaincore.ErrStorageFailure)
					if v != (identitymodel.OwnerCredential{}) {
						t.Fatal("corrupt Owner escaped")
					}
				case "device-role":
					_, e = db.Exec("UPDATE device_credentials SET node_role='bad'")
					checkError(t, e, nil)
					v, e := tx.Identity().GetDevice(tx.Context(), d.Ref)
					checkError(t, e, domaincore.ErrStorageFailure)
					if v != (identitymodel.DeviceCredential{}) {
						t.Fatal("corrupt Device escaped")
					}
				case "agent-scope":
					_, e = db.Exec("UPDATE agent_credentials SET scopes='[\"wallet.restore\"]'")
					checkError(t, e, nil)
					v, e := tx.Identity().GetAgent(tx.Context(), a.Ref)
					checkError(t, e, domaincore.ErrStorageFailure)
					if !reflect.DeepEqual(v, identitymodel.AgentCredential{}) {
						t.Fatal("corrupt Agent escaped")
					}
				}
				return nil
			})
			checkError(t, err, domaincore.ErrStorageFailure)
		})
	}
}

// Two valid, concurrent Local HD enrollments must arbitrate the same public key
// inside the credential write transaction, regardless of which wallet wins.
func TestAgentKeyHasOneLocalHDWalletAcrossConcurrentWrites(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	_, _, first := credentialFixtures()
	second := first.Clone()
	second.Ref.Wallet.WalletID = "wallet-2"
	start := make(chan struct{})
	type attempt struct {
		candidate identitymodel.AgentCredential
		err       error
	}
	results := make(chan attempt, 2)
	write := func(candidate identitymodel.AgentCredential) error {
		return s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
			return tx.Identity().CreateAgent(tx.Context(), candidate)
		})
	}
	for _, candidate := range []identitymodel.AgentCredential{first, second} {
		go func() { <-start; results <- attempt{candidate, write(candidate)} }()
	}
	close(start)
	a, b := <-results, <-results
	for _, r := range []*attempt{&a, &b} {
		if errors.Is(r.err, domaincore.ErrTransactionInUse) {
			r.err = write(r.candidate)
		}
	}
	if a.err == nil {
		checkError(t, b.err, domaincore.ErrBindingConflict)
	} else {
		checkError(t, a.err, domaincore.ErrBindingConflict)
		checkError(t, b.err, nil)
	}
	winners := 0
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		for _, candidate := range []identitymodel.AgentCredential{first, second} {
			active, e := tx.Identity().GetActiveAgent(tx.Context(), candidate.Ref.Wallet)
			if e == nil && active.Key == first.Key {
				winners++
			} else {
				checkError(t, e, domaincore.ErrNotFound)
			}
		}
		return nil
	}), nil)
	if winners != 1 {
		t.Fatalf("active wallets=%d", winners)
	}
}
