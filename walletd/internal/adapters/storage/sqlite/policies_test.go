//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

// Public signed fixtures exercise storage constraints only; runtime/Owner
// authorization and atomic Agent changes are covered by keyruntime tests.
func policyStorageRecord(t testing.TB, id string, fields policy.ManifestFields, before policy.Head, changed bool) policy.ActivationRecord {
	t.Helper()
	manifests, _ := canonicalcbor.NewPolicyManifestCodec()
	bodies, _ := canonicalcbor.NewPolicyActivationCodec()
	codec, _ := canonicalcbor.New()
	m, e := policy.NewManifest(fields)
	if e != nil {
		t.Fatal(e)
	}
	h, e := manifests.HashManifest(m)
	if e != nil {
		t.Fatal(e)
	}
	owner := ed25519.NewKeyFromSeed(policyvectors.Hex(t, policyvectors.OwnerSeedHex))
	signed := policy.SignedManifest{Manifest: m, Signature: identity.MessageSignature(ed25519.Sign(owner, h[:]))}
	body := policy.ActivationBody{Scope: fields.Scope, OperationID: core.OperationID(id), ManifestHash: h}
	bodyHash, e := bodies.HashPolicyActivationBody(body)
	if e != nil {
		t.Fatal(e)
	}
	issued := fields.NotBefore + 1000
	command := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: fields.Scope.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: fields.Scope.Wallet.InstanceID, WalletID: fields.Scope.Wallet.WalletID}, Algorithm: identity.AlgorithmEd25519, KeyID: fields.OwnerKeyID, CredentialVersion: core.StateVersion(fields.OwnerCredentialVersion), BodyType: "policy.write.v1", BodyHash: bodyHash}, MessageID: "owner-" + id, Request: identity.RequestBinding{RequestID: id, IdempotencyKey: id}, CommandSequence: 2, PreviousCommandHash: identity.MessageDigest{2}, IssuedAt: issued, Expiry: issued + 60000}
	ch, e := codec.HashOwnerCommand(command)
	if e != nil {
		t.Fatal(e)
	}
	auth := identity.SignedOwnerCommand{Message: command, Signature: identity.MessageSignature(ed25519.Sign(owner, ch[:]))}
	encoded, e := codec.EncodeSignedOwnerCommand(auth)
	if e != nil {
		t.Fatal(e)
	}
	proof := sha256.Sum256(append([]byte("agent-wallet/authenticated-proof/v1\x00"+string(identity.DomainOwnerCommand)+"\x00"), encoded...))
	r := policy.ActivationRecord{Body: body, BodyHash: bodyHash, Request: policy.ActivationRequest{OperationID: body.OperationID, Signed: signed, Authorization: auth}, Before: before, RootIdentityHash: [32]byte{3}, CommandHash: ch, ProofHash: identity.MessageDigest(proof), CreatedAt: time.UnixMilli(int64(issued) + 1).UTC(), Result: policy.ActivationResult{Ref: body.Ref(), PolicyVersion: fields.PolicyVersion, ManifestHash: h, AgentID: fields.Agent.AgentID, CredentialVersion: fields.Agent.CredentialVersion, BindingVersion: fields.Agent.BindingVersion, CredentialRecordVersion: 2, AgentStatus: fields.Agent.Status, WalletState: core.WalletLocked, WalletVersion: 7, Changed: changed, BindingChange: policy.BindingKeep}}
	if e = r.Validate(); e != nil {
		t.Fatal(e)
	}
	return r
}
func createPolicyOperation(t testing.TB, tx ports.TxPorts, r policy.ActivationRecord) error {
	t.Helper()
	return tx.Operations().Create(tx.Context(), storage.OperationRecord{Ref: r.Body.Ref(), Kind: core.OperationAuthenticatedRequest, State: core.OperationPending, RecordVersion: core.RecordVersion{Version: 1, CreatedAt: r.CreatedAt, UpdatedAt: r.CreatedAt}})
}
func insertPolicyFixture(t *testing.T, s *Store) policy.ActivationRecord {
	t.Helper()
	fields := policyvectors.Load(t)[0].Fields(t)
	r := policyStorageRecord(t, "policy-first", fields, policy.Head{Scope: fields.Scope}, true)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		if e := createPolicyOperation(t, tx, r); e != nil {
			return e
		}
		return tx.Policies().Activate(tx.Context(), r)
	}), nil)
	return r
}

func TestPolicyRepositoryAtomicHistoryNoOpAndRestart(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedSecretParents(t, s)
	first := insertPolicyFixture(t, s)
	fields := first.Request.Signed.Manifest.Fields()
	fields.PolicyVersion++
	fields.PreviousPolicyHash = first.Body.ManifestHash
	fields.Rules.TransactionCount--
	second := policyStorageRecord(t, "policy-second", fields, policy.Head{Scope: first.Body.Scope, Version: 1, Hash: first.Body.ManifestHash}, true)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		if e := createPolicyOperation(t, tx, second); e != nil {
			return e
		}
		return tx.Policies().Activate(tx.Context(), second)
	}), nil)
	var escaped ports.PolicyRepository
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		r := tx.Policies()
		escaped = r
		current, e := r.GetCurrent(tx.Context(), fields.Scope.Wallet)
		if e != nil {
			return e
		}
		if current.Ref().Version != 2 || current.Hash != second.Body.ManifestHash {
			t.Fatal("wrong current head")
		}
		old, e := r.Get(tx.Context(), policy.RecordRef{Wallet: fields.Scope.Wallet, Version: 1})
		if e != nil {
			return e
		}
		if old.Hash != first.Body.ManifestHash {
			t.Fatal("history overwritten")
		}
		got, e := r.GetActivation(tx.Context(), second.Body.Ref())
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(got, second) {
			t.Fatal("receipt mismatch")
		}
		copy := got.Request.Signed.Manifest.Fields()
		copy.Agent.Scopes[0] = "owner.rotate"
		if got.Request.Signed.Manifest.Validate() != nil {
			t.Fatal("aliased rules")
		}
		return nil
	}), nil)
	noOp := policyStorageRecord(t, "policy-noop", fields, policy.Head{Scope: fields.Scope, Version: 2, Hash: second.Body.ManifestHash}, false)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		if e := createPolicyOperation(t, tx, noOp); e != nil {
			return e
		}
		return tx.Policies().Activate(tx.Context(), noOp)
	}), nil)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		got, e := tx.Policies().GetCurrent(tx.Context(), fields.Scope.Wallet)
		if e != nil {
			return e
		}
		if got.ActivationOperationID != second.Body.OperationID {
			t.Fatal("no-op replaced original activation")
		}
		r, e := tx.Policies().GetActivation(tx.Context(), noOp.Body.Ref())
		if e != nil {
			return e
		}
		if r.Result.Changed {
			t.Fatal("no-op receipt changed")
		}
		return nil
	}), nil)
	if _, e := escaped.GetCurrent(context.Background(), fields.Scope.Wallet); e != core.ErrTransactionClosed {
		t.Fatal(e)
	}
}

func TestPolicyRepositoryRejectsForkStaleRootAndPartialCommit(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	first := insertPolicyFixture(t, s)
	head := policy.Head{Scope: first.Body.Scope, Version: 1, Hash: first.Body.ManifestHash}
	fields := first.Request.Signed.Manifest.Fields()
	fields.PolicyVersion = 2
	fields.PreviousPolicyHash = head.Hash
	second := policyStorageRecord(t, "policy-2", fields, head, true)
	for _, kind := range []string{"root", "stale-head", "wrong-scope", "hash", "missing-operation", "outer-error"} {
		t.Run(kind, func(t *testing.T) {
			r := second
			switch kind {
			case "root":
				r.RootIdentityHash[0] ^= 1
			case "stale-head":
				r.Before.Hash[0] ^= 1
			case "wrong-scope":
				r.Body.Scope.Wallet.WalletID = "wallet-2"
			case "hash":
				r.Body.ManifestHash[0] ^= 1
			}
			e := s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				if kind != "missing-operation" {
					if e := createPolicyOperation(t, tx, r); e != nil {
						return e
					}
				}
				if e := tx.Policies().Activate(tx.Context(), r); e != nil {
					return e
				}
				if kind == "outer-error" {
					return core.ErrStorageFailure
				}
				return nil
			})
			if e == nil {
				t.Fatal("invalid/partial policy committed")
			}
			checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				got, e := tx.Policies().GetCurrent(tx.Context(), head.Scope.Wallet)
				if e == nil && got.Hash != first.Body.ManifestHash {
					t.Fatal("failed attempt changed head")
				}
				return e
			}), nil)
		})
	}
}

func TestPolicyRepositoryDetectsHollowOrCorruptCurrentState(t *testing.T) {
	for _, statement := range []string{"DELETE FROM policy_heads", "DELETE FROM policy_activation_records", "UPDATE policy_manifests SET signed_manifest=x'a0'", "UPDATE policy_activation_records SET record_json=json_set(record_json,'$.unknown',1)"} {
		t.Run(statement, func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			seedSecretParents(t, s)
			r := insertPolicyFixture(t, s)
			_, e := s.db.Exec(statement)
			checkError(t, e, nil)
			e = s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				got, e := tx.Policies().GetCurrent(tx.Context(), r.Body.Scope.Wallet)
				if e == nil || !reflect.DeepEqual(got, policy.Record{}) {
					t.Fatal("corrupt state accepted", e)
				}
				return e
			})
			checkError(t, e, core.ErrStorageFailure)
		})
	}
}

func TestPolicyReopenPreservesExistingState(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	seedSecretParents(t, initialStore)
	createCredentialFixtures(t, initialStore)
	s := reopenBaselineStore(t, initialStore, opts)
	var count int
	for _, table := range []string{"policy_manifests", "policy_heads", "policy_activation_records"} {
		checkError(t, s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&count), nil)
		if count != 0 {
			t.Fatal("reopen invented a policy")
		}
	}
	_, _, agent := credentialFixtures()
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		got, e := tx.Identity().GetActiveAgent(tx.Context(), agent.Ref.Wallet)
		if e == nil && !reflect.DeepEqual(got, agent) {
			t.Fatal("reopen changed Agent")
		}
		return e
	}), nil)
}

func FuzzPolicyActivationStoredEvidence(f *testing.F) {
	fields := policyvectors.Load(f)[0].Fields(f)
	r := policyStorageRecord(f, "stored-policy", fields, policy.Head{Scope: fields.Scope}, true)
	raw, e := encodeActivation(r)
	if e != nil {
		f.Fatal(e)
	}
	f.Add(raw)
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, data []byte) {
		value, e := decodeActivation(data)
		if e != nil {
			if !reflect.DeepEqual(value, policy.ActivationRecord{}) {
				t.Fatal("partial receipt")
			}
			return
		}
		encoded, e := encodeActivation(value)
		if e != nil || !bytes.Equal(data, encoded) || value.Validate() != nil {
			t.Fatal("noncanonical receipt accepted")
		}
		if !json.Valid(encoded) {
			t.Fatal("invalid JSON")
		}
	})
}

func TestPolicyRepositoryMissingAndScopeReadsReturnZero(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	first := insertPolicyFixture(t, s)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		for _, wallet := range []core.WalletRef{{InstanceID: "instance-1", WalletID: "wallet-2"}, {InstanceID: "foreign", WalletID: "wallet-1"}} {
			out, e := tx.Policies().GetCurrent(tx.Context(), wallet)
			if e == nil || !reflect.DeepEqual(out, policy.Record{}) {
				t.Fatal("scope read leaked value")
			}
		}
		ref := first.Body.Ref()
		ref.OperationID = "missing"
		out, e := tx.Policies().GetActivation(tx.Context(), ref)
		if !errors.Is(e, core.ErrNotFound) || !reflect.DeepEqual(out, policy.ActivationRecord{}) {
			t.Fatal("missing receipt leaked value")
		}
		return nil
	}), nil)
}
