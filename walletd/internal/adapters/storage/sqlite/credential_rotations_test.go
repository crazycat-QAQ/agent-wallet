//go:build linux || darwin

package sqlite

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

// Shape-only PUBLIC repository fixture. Application/identity tests verify real
// Owner authorization, possession, canonical hashes and committed replay links.
func ownerRotationRecordFixture() identitymodel.CredentialRotationRecord {
	key := credentialKeyFixture(60)
	at := repoVersion().CreatedAt
	b := identitymodel.OwnerRotationBody{InstanceID: "instance-1", OperationID: "rotation-1", ExpectedCredentialVersion: 1, ExpectedRecordVersion: 1, PublicKey: key.PublicKey}
	m := identitymodel.SignedOwnerCommand{Message: identitymodel.OwnerCommand{Header: identitymodel.MessageHeader{APIVersion: 1, Domain: identitymodel.DomainOwnerCommand, Environment: "test", Resource: identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: "instance-1"}, Algorithm: identitymodel.AlgorithmEd25519, KeyID: credentialKeyFixture(59).KeyID, CredentialVersion: 1, BodyType: "owner.rotate.v1", BodyHash: identitymodel.MessageDigest{1}}, MessageID: "rotation-proof", Request: identitymodel.RequestBinding{RequestID: "rotation-1", IdempotencyKey: "rotation-key"}, CommandSequence: 2, PreviousCommandHash: identitymodel.MessageDigest{2}, IssuedAt: identitymodel.MessageTime(at.UnixMilli()), Expiry: identitymodel.MessageTime(at.Add(time.Minute).UnixMilli())}, Signature: identitymodel.MessageSignature{1}}
	proof := m
	proof.Message.Header.KeyID = key.KeyID
	proof.Message.Header.CredentialVersion = 2
	proof.Signature = identitymodel.MessageSignature{2}
	return identitymodel.CredentialRotationRecord{Ref: identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, OperationID: b.OperationID}, Subject: identitymodel.ReplaySubject{InstanceID: "instance-1", Kind: identitymodel.PrincipalOwner, PrincipalID: "instance-1", CredentialVersion: 2}, OwnerBody: b, Authorization: m, NewOwnerProof: proof, PublicKey: key.PublicKey, KeyID: key.KeyID, CommandHash: identitymodel.MessageDigest{3}, ProofHash: identitymodel.MessageDigest{4}, CreatedAt: at}
}

func TestCredentialRotationRepositoryImmutableScopedAndValidated(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	r := ownerRotationRecordFixture()
	var escaped storageports.CredentialRotationRepository
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		c := tx.Context()
		op := repoOperation("rotation-1")
		op.Kind = domaincore.OperationAuthenticatedRequest
		if e := tx.Operations().Create(c, op); e != nil {
			return e
		}
		if e := tx.Rotations().Create(c, r); e != nil {
			return e
		}
		escaped = tx.Rotations()
		got, e := escaped.GetByCredential(c, r.Subject)
		if e != nil {
			return e
		}
		if got.PublicKey != r.PublicKey || got.Authorization != r.Authorization {
			t.Fatal("public evidence changed")
		}
		checkError(t, tx.Rotations().Create(c, r), domaincore.ErrAlreadyExists)
		foreign := r.Ref
		foreign.Scope.InstanceID = "foreign"
		_, e = tx.Rotations().Get(c, foreign)
		checkError(t, e, domaincore.ErrScopeMismatch)
		return nil
	}), nil)
	_, e := escaped.Get(context.Background(), r.Ref)
	checkError(t, e, domaincore.ErrTransactionClosed)
	// Canonical internal JSON, not arbitrary permissive JSON, is required.
	_, e = s.db.Exec("UPDATE credential_rotation_records SET record_json=json_set(record_json,'$.unexpected',1)")
	checkError(t, e, nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		got, e := tx.Rotations().Get(tx.Context(), r.Ref)
		if got.Ref.OperationID != "" {
			t.Fatal("partial corrupt proof escaped")
		}
		return e
	}), domaincore.ErrStorageFailure)
}

func TestCredentialRotationReopenPreservesReplayHead(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	initial := seedReplayOwner(t, initialStore)
	r := replayRecordFixture()
	r.Subject.WalletID = ""
	r.Subject.Kind = identitymodel.PrincipalOwner
	r.Subject.PrincipalID = "instance-1"
	r.Proof.SessionID = ""
	r.Proof.Sequence = 2
	r.Proof.PreviousCommandHash = initial.OwnerCommandHash
	r.Domain = identitymodel.DomainOwnerCommand
	checkError(t, initialStore.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		if e := createReplayAssociation(tx.Context(), tx, r); e != nil {
			return e
		}
		return tx.Replay().Consume(tx.Context(), r)
	}), nil)
	current := reopenBaselineStore(t, initialStore, opts)
	checkError(t, current.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		h, e := tx.Replay().GetOwnerHead(tx.Context(), "instance-1")
		if e != nil {
			return e
		}
		if h.Sequence != 2 || h.CommandHash != r.SigningHash || h.CredentialVersion != 1 {
			t.Fatal("reopen reset Owner command chain")
		}
		return nil
	}), nil)
	var count, strict, version int
	checkError(t, current.db.QueryRow("SELECT count(*) FROM credential_rotation_records").Scan(&count), nil)
	checkError(t, current.db.QueryRow("SELECT strict FROM pragma_table_list WHERE name='credential_rotation_records'").Scan(&strict), nil)
	checkError(t, current.db.QueryRow("PRAGMA user_version").Scan(&version), nil)
	if count != 0 || strict != 1 || version != expectedSchemaVersion {
		t.Fatal("reopen invented evidence or changed profile")
	}
	checkError(t, current.IntegrityCheck(context.Background()), nil)
}
