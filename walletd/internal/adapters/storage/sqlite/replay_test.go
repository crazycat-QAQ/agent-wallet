//go:build linux || darwin

package sqlite

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"maps"
	"testing"
	"time"
)

func replayRecordFixture() identitymodel.ReplayRecord {
	at := repoVersion().CreatedAt
	return identitymodel.ReplayRecord{Subject: identitymodel.ReplaySubject{InstanceID: "instance-1", WalletID: "a", Kind: identitymodel.PrincipalAgent, PrincipalID: "agent-a", CredentialVersion: 1}, Proof: identitymodel.ReplayProof{MessageID: "message-1", SessionID: "session-1", Sequence: 1}, Domain: identitymodel.DomainAgentRequest, Idempotency: storagemodel.IdempotencyRef{Scope: domaincore.OperationScope{InstanceID: "instance-1", WalletID: "a"}, CallerID: "caller-a", Kind: domaincore.OperationAuthenticatedRequest, Key: "key-1"}, RequestID: "request-1", RequestHash: identitymodel.MessageDigest{1}, SigningHash: identitymodel.MessageDigest{2}, ProofHash: identitymodel.MessageDigest{3}, OperationID: "request-op-1", IssuedAt: identitymodel.MessageTime(at.UnixMilli()), Expiry: identitymodel.MessageTime(at.Add(time.Minute).UnixMilli()), CreatedAt: at}
}

func createReplayAssociation(c context.Context, tx storageports.TxPorts, r identitymodel.ReplayRecord) error {
	op := storagemodel.OperationRecord{Ref: domaincore.OperationRef{Scope: r.Idempotency.Scope, OperationID: r.OperationID}, Kind: r.Idempotency.Kind, State: domaincore.OperationPending, RecordVersion: repoVersion()}
	if e := tx.Operations().Create(c, op); e != nil {
		return e
	}
	_, e := tx.Idempotency().CreateOrGet(c, storagemodel.IdempotencyRecord{Ref: r.Idempotency, BodyHash: [32]byte(r.RequestHash), OperationID: r.OperationID, CreatedAt: r.CreatedAt})
	return e
}

func seedReplayWallet(t *testing.T, s *Store) {
	t.Helper()
	initializeRepo(t, s, domaincore.RoleLocal)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return tx.Wallets().Create(tx.Context(), repoWallet("a")) }), nil)
}

func TestReplayRepositoryLifecycleScopeAndPersistence(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedReplayWallet(t, s)
	r := replayRecordFixture()
	ctx := context.Background()
	var escaped storageports.ReplayRepository
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		escaped = tx.Replay()
		if e := createReplayAssociation(tx.Context(), tx, r); e != nil {
			return e
		}
		return escaped.Consume(tx.Context(), r)
	}), nil)
	_, e := escaped.Get(ctx, r.Ref())
	checkError(t, e, domaincore.ErrTransactionClosed)
	checkError(t, s.Close(ctx), nil)
	s = openStore(t, opts)
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		got, e := tx.Replay().Get(tx.Context(), r.Ref())
		if e != nil {
			return e
		}
		if got != r {
			t.Fatal("reopen changed replay receipt")
		}
		bad := r.Ref()
		bad.Subject.InstanceID = "foreign"
		_, e = tx.Replay().Get(tx.Context(), bad)
		checkError(t, e, domaincore.ErrScopeMismatch)
		return nil
	}), nil)
	for _, which := range []string{"duplicate-message", "old-sequence", "gap"} {
		candidate := r
		candidate.OperationID = domaincore.OperationID("op-" + which)
		candidate.Idempotency.Key = "key-" + which
		switch which {
		case "duplicate-message":
			candidate.Proof.SessionID = "another-session"
		case "old-sequence":
			candidate.Proof.MessageID = "new-message"
		case "gap":
			candidate.Proof.MessageID = "gap-message"
			candidate.Proof.Sequence = 3
		}
		checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			if e := createReplayAssociation(tx.Context(), tx, candidate); e != nil {
				return e
			}
			return tx.Replay().Consume(tx.Context(), candidate)
		}), domaincore.ErrReplayDetected)
		checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			_, e := tx.Idempotency().Get(tx.Context(), candidate.Idempotency)
			checkError(t, e, domaincore.ErrNotFound)
			return nil
		}), nil)
	}
	next := r
	next.Proof.MessageID = "message-2"
	next.Proof.Sequence = 2
	next.OperationID = "request-op-2"
	next.Idempotency.Key = "key-2"
	checkError(t, s.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if e := createReplayAssociation(tx.Context(), tx, next); e != nil {
			return e
		}
		return tx.Replay().Consume(tx.Context(), next)
	}), nil)
	checkError(t, s.IntegrityCheck(ctx), nil)
}

func replaySQLFixture(r identitymodel.ReplayRecord) map[string]any {
	return map[string]any{"instance_id": r.Subject.InstanceID, "subject_wallet_id": r.Subject.WalletID, "principal_type": r.Subject.Kind, "principal_id": r.Subject.PrincipalID, "credential_version": 1, "message_id": r.Proof.MessageID, "session_id": r.Proof.SessionID, "sequence": int64(r.Proof.Sequence), "previous_command_hash": r.Proof.PreviousCommandHash[:], "message_domain": r.Domain, "wallet_id": r.Idempotency.Scope.WalletID, "caller_id": r.Idempotency.CallerID, "kind": r.Idempotency.Kind, "idempotency_key": r.Idempotency.Key, "request_id": r.RequestID, "request_hash": r.RequestHash[:], "signing_hash": r.SigningHash[:], "proof_hash": r.ProofHash[:], "operation_id": r.OperationID, "issued_at": int64(r.IssuedAt), "expiry": int64(r.Expiry), "created_at": r.CreatedAt.Format(businessTimeLayout)}
}

func TestReplaySQLConstraintsAndExactIdempotencyAssociation(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedReplayWallet(t, s)
	r := replayRecordFixture()
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return createReplayAssociation(tx.Context(), tx, r) }), nil)
	base := replaySQLFixture(r)
	for _, change := range []func(map[string]any){
		func(m map[string]any) { m["sequence"] = 0 }, func(m map[string]any) { m["sequence"] = -1 }, func(m map[string]any) { m["sequence"] = 1.5 },
		func(m map[string]any) { m["principal_id"] = "a\x00b" }, func(m map[string]any) { m["credential_version"] = 0 }, func(m map[string]any) { m["message_id"] = "" }, func(m map[string]any) { m["session_id"] = "" },
		func(m map[string]any) { m["principal_type"] = "owner" }, func(m map[string]any) { m["subject_wallet_id"] = "b" }, func(m map[string]any) { m["message_domain"] = identitymodel.DomainOwnerCommand },
		func(m map[string]any) { m["previous_command_hash"] = shaBytes("not-owner") }, func(m map[string]any) { m["proof_hash"] = make([]byte, 32) }, func(m map[string]any) { m["proof_hash"] = []byte{1} },
		func(m map[string]any) { m["request_hash"] = shaBytes("different-request") }, func(m map[string]any) { m["operation_id"] = "another" }, func(m map[string]any) { m["caller_id"] = "another" },
		func(m map[string]any) { m["expiry"] = m["issued_at"] }, func(m map[string]any) { m["issued_at"] = nil }, func(m map[string]any) { m["created_at"] = "2026-02-30T00:00:00.000000000Z" },
	} {
		row := maps.Clone(base)
		change(row)
		requireConstraint(t, insertFixture(s.db, "replay_records", row))
	}
	checkError(t, insertFixture(s.db, "replay_records", base), nil)
	duplicate := maps.Clone(base)
	duplicate["session_id"] = "other-session"
	requireConstraint(t, insertFixture(s.db, "replay_records", duplicate))
	duplicate = maps.Clone(base)
	duplicate["message_id"] = "other-message"
	requireConstraint(t, insertFixture(s.db, "replay_records", duplicate))
	// A syntactically valid but corrupt receipt must never be returned as success.
	c, e := s.db.Conn(context.Background())
	checkError(t, e, nil)
	for _, q := range []string{"PRAGMA ignore_check_constraints=ON", "UPDATE replay_records SET proof_hash=zeroblob(32)", "PRAGMA ignore_check_constraints=OFF"} {
		_, e = c.ExecContext(context.Background(), q)
		checkError(t, e, nil)
	}
	checkError(t, c.Close(), nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		got, e := tx.Replay().Get(tx.Context(), r.Ref())
		if got != (identitymodel.ReplayRecord{}) {
			t.Fatal("partial corrupt receipt escaped")
		}
		return e
	}), domaincore.ErrStorageFailure)
}

func TestReplayReopenPreservesGenesisAndNeverResets(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	r := seedReplayOwner(t, initialStore)
	s := reopenBaselineStore(t, initialStore, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		h, e := tx.Replay().GetOwnerHead(tx.Context(), "instance-1")
		if e != nil {
			return e
		}
		if h.Sequence != 1 || h.CommandHash != r.OwnerCommandHash || h.Version != 1 || h.CredentialVersion != 1 {
			t.Fatal("reopen invented another genesis")
		}
		return nil
	}), nil)
	checkError(t, s.Migrate(context.Background()), nil)
	// Removing the head must not turn a later call into a new initialization.
	_, e := s.db.Exec("DELETE FROM command_chain_heads")
	checkError(t, e, nil)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		return tx.Replay().InitializeOwnerChain(tx.Context(), "instance-1")
	}), domaincore.ErrInvalidTransition)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		_, e := tx.Replay().GetOwnerHead(tx.Context(), "instance-1")
		return e
	}), domaincore.ErrNotFound)
}

func TestAuthenticatedOperationsPreserveLegacyNamespaceAndList(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedReplayWallet(t, s)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		c := tx.Context()
		legacy := repoOperation("a-legacy")
		if e := tx.Operations().Create(c, legacy); e != nil {
			return e
		}
		auth := legacy
		auth.Kind = domaincore.OperationAuthenticatedRequest
		auth.Ref.OperationID = "b-auth"
		if e := tx.Operations().Create(c, auth); e != nil {
			return e
		}
		collision := auth
		collision.Ref.Scope.WalletID = "a"
		checkError(t, tx.Operations().Create(c, collision), domaincore.ErrAlreadyExists)
		collision.Ref.OperationID = legacy.Ref.OperationID
		checkError(t, tx.Operations().Create(c, collision), domaincore.ErrAlreadyExists)
		legacy.Ref.OperationID = auth.Ref.OperationID
		checkError(t, tx.Operations().Create(c, legacy), domaincore.ErrAlreadyExists)
		page, e := tx.Operations().List(c, storagemodel.OperationQuery{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, Page: storagemodel.PageRequest{Limit: 1}})
		if e != nil {
			return e
		}
		if len(page) != 1 || page[0].Ref.OperationID != "a-legacy" {
			t.Fatal("mixed list first cursor wrong")
		}
		page, e = tx.Operations().List(c, storagemodel.OperationQuery{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, Page: storagemodel.PageRequest{AfterID: "a-legacy", Limit: 1}})
		if e != nil {
			return e
		}
		if len(page) != 1 || page[0].Ref.OperationID != "b-auth" {
			t.Fatal("mixed list lost auth operation")
		}
		return nil
	}), nil)
}
