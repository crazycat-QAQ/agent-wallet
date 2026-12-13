//go:build linux || darwin

package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testInstance domaincore.InstanceID = "instance-1"

func expect(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func walletRef(id string) domaincore.WalletRef {
	return domaincore.WalletRef{InstanceID: testInstance, WalletID: domaincore.WalletID(id)}
}

type uowFunc func(context.Context, func(storageports.TxPorts) error) error

func (f uowFunc) WithinTransaction(c context.Context, fn func(storageports.TxPorts) error) error {
	return f(c, fn)
}

func seedServiceWallet(t *testing.T, store storageports.UnitOfWork, ref domaincore.WalletRef, mode domaincore.WalletMode) {
	t.Helper()
	at := time.Date(2026, 10, 19, 11, 59, 0, 0, time.UTC)
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		return tx.Wallets().Create(tx.Context(), storagemodel.WalletMetadata{Ref: ref, Mode: mode, State: domaincore.WalletCreatePending, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}})
	}), nil)
}

// This fixture seeds only public authenticated registry/history data. No IDK,
// WDK, secret handle, runtime import, or test-only production bypass is needed.
// Real initialization/unseal/rotation integration remains in keyruntime tests.
func publicAuthenticationStore(t *testing.T, role domaincore.NodeRole) (*sqlite.Store, sqlite.Options, protocolports.CanonicalCodec, protocolports.IdentitySignatures, identitymodel.MessageDigest, time.Time) {
	t.Helper()
	root, e := filepath.EvalSymlinks(t.TempDir())
	expect(t, e, nil)
	opts := sqlite.Options{Directory: localfs.Options{Path: filepath.Join(root, "instance"), DevelopmentMode: true}}
	store, e := sqlite.Open(context.Background(), opts)
	expect(t, e, nil)
	t.Cleanup(func() { expect(t, store.Close(context.Background()), nil) })
	codec, e := canonicalcbor.New()
	expect(t, e, nil)
	signatures, e := identity.New(codec)
	expect(t, e, nil)
	at := time.Date(2026, 10, 19, 11, 59, 0, 0, time.UTC)
	owner := publicCredential(authenticationPrivate(t, 51))
	device := publicCredential(authenticationPrivate(t, 151))
	audit := publicCredential(authenticationPrivate(t, 152))
	intent := identitymodel.InstanceInitIntent{InstanceInitParameters: identitymodel.InstanceInitParameters{InstanceID: testInstance, NodeRole: role, Environment: "test"}, OperationID: "init-1", OwnerPublicKey: owner.PublicKey}
	body, e := codec.HashInstanceInitIntent(intent)
	expect(t, e, nil)
	command := identitymodel.OwnerCommand{Header: identitymodel.MessageHeader{APIVersion: 1, Domain: identitymodel.DomainOwnerCommand, Environment: "test", Resource: identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: testInstance}, Algorithm: identitymodel.AlgorithmEd25519, KeyID: owner.KeyID, CredentialVersion: 1, BodyType: identitymodel.BodyInstanceInit, BodyHash: body}, MessageID: "init-owner-proof", Request: identitymodel.RequestBinding{RequestID: "init-1", IdempotencyKey: identitymodel.InstanceInitIdentityKey}, CommandSequence: 1, IssuedAt: identitymodel.MessageTime(at.UnixMilli()), Expiry: identitymodel.MessageTime(at.Add(time.Minute).UnixMilli())}
	genesis, e := codec.HashOwnerCommand(command)
	expect(t, e, nil)
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		ctx := tx.Context()
		record := domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}
		parent := storagemodel.InstanceMetadata{ID: testInstance, NodeRole: role, Environment: "test", State: domaincore.InstanceUninitialized, RecordVersion: record}
		if e := tx.Instances().Create(ctx, parent); e != nil {
			return e
		}
		op := storagemodel.OperationRecord{Ref: domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: "init-1"}, Kind: domaincore.OperationInstanceInit, State: domaincore.OperationPending, RecordVersion: record}
		if e := tx.Operations().Create(ctx, op); e != nil {
			return e
		}
		op.Version++
		op.State = domaincore.OperationRunning
		if e := tx.Operations().CompareAndSet(ctx, 1, op); e != nil {
			return e
		}
		if e := tx.InstanceIdentity().CreateBinding(ctx, identitymodel.InstanceInitBinding{Intent: intent, BodyHash: body, CreatedAt: at}); e != nil {
			return e
		}
		if e := tx.InstanceIdentity().CreateIdentity(ctx, identitymodel.InstanceIdentityRecord{InstanceID: testInstance, OperationID: "init-1", DevicePublicKey: device.PublicKey, DeviceKeyID: device.KeyID, AuditPublicKey: audit.PublicKey, AuditKeyID: audit.KeyID, OwnerCommandHash: genesis, CreatedAt: at}); e != nil {
			return e
		}
		if e := tx.Replay().InitializeOwnerChain(ctx, testInstance); e != nil {
			return e
		}
		parent.Version++
		parent.State = domaincore.InstanceInitialized
		parent.OwnerPublicKeyVersion = 1
		if e := tx.Instances().CompareAndSet(ctx, 1, parent); e != nil {
			return e
		}
		if e := tx.Identity().CreateOwner(ctx, identitymodel.OwnerCredential{Ref: identitymodel.OwnerCredentialRef{InstanceID: testInstance, CredentialVersion: 1}, Key: owner, Status: identitymodel.CredentialActive, RecordVersion: record}); e != nil {
			return e
		}
		op.Version++
		op.State = domaincore.OperationSucceeded
		op.Result = []byte("public-initialization-fixture")
		return tx.Operations().CompareAndSet(ctx, 2, op)
	}), nil)
	return store, opts, codec, signatures, genesis, at
}

const errorCanary = "CANARY-private-password-seed-and-driver-path"

func assertSanitizedFailure(t *testing.T, result any, got, want, injected error) {
	t.Helper()
	// Equality is intentional: errors.Is alone would accept a retained wrapper
	// or errors.Join tree containing the original secret-bearing error.
	if got != want {
		t.Fatalf("error was not the exact stable category: got type %T, want %v", got, want)
	}
	if errors.Is(got, injected) || errors.Unwrap(got) != nil {
		t.Fatal("original error chain escaped")
	}
	if _, ok := got.(interface{ Unwrap() []error }); ok {
		t.Fatal("joined error chain escaped")
	}
	if result != nil && !reflect.ValueOf(result).IsZero() {
		t.Fatal("failure exposed a partial result")
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Error("failed", "error", got)
	if strings.Contains(fmt.Sprintf("%v %+v %#v", got, got, got)+log.String(), errorCanary) {
		t.Fatal("error formatting or logging exposed the canary")
	}
}
