//go:build linux || darwin

package command

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestInstanceCommandRestartsAfterOwnerAndDeviceRotation(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	initial := f.init(t, commandTestPassword, ExitOK)
	ctx := context.Background()
	store, err := openCommandStore(ctx, f.cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	n, err := loadCommandNode(ctx, ctx, f.cfg, store)
	if err != nil {
		_ = store.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.close() })
	codec, err := canonicalcbor.New()
	if err != nil {
		t.Fatal(err)
	}
	old := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{81}, 32))
	defer clear(old)
	next := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{82}, 32))
	defer clear(next)
	sign := func(m *identitymodel.SignedOwnerCommand, key ed25519.PrivateKey) {
		h, e := codec.HashOwnerCommand(m.Message)
		if e != nil {
			t.Fatal(e)
		}
		m.Signature = identitymodel.MessageSignature(ed25519.Sign(key, h[:]))
	}
	command := func(op domaincore.OperationID, kind identitymodel.BodyType, hash identitymodel.MessageDigest, key ed25519.PrivateKey) identitymodel.SignedOwnerCommand {
		var owner identitymodel.OwnerCredential
		var head identitymodel.CommandChainHead
		e := store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			var e error
			owner, e = tx.Identity().GetActiveOwner(tx.Context(), f.cfg.InstanceID)
			if e != nil {
				return e
			}
			head, e = tx.Replay().GetOwnerHead(tx.Context(), f.cfg.InstanceID)
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		now := time.Now().UTC()
		m := identitymodel.SignedOwnerCommand{Message: identitymodel.OwnerCommand{Header: identitymodel.MessageHeader{APIVersion: 1, Domain: identitymodel.DomainOwnerCommand, Environment: f.cfg.Environment, Resource: identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: f.cfg.InstanceID}, Algorithm: identitymodel.AlgorithmEd25519, KeyID: owner.Key.KeyID, CredentialVersion: domaincore.StateVersion(owner.Ref.CredentialVersion), BodyType: kind, BodyHash: hash}, MessageID: string(op), Request: identitymodel.RequestBinding{RequestID: string(op), IdempotencyKey: string(op)}, CommandSequence: head.Sequence + 1, PreviousCommandHash: head.CommandHash, IssuedAt: identitymodel.MessageTime(now.UnixMilli()), Expiry: identitymodel.MessageTime(now.Add(5 * time.Minute).UnixMilli())}}
		sign(&m, key)
		return m
	}
	body := identitymodel.OwnerRotationBody{InstanceID: f.cfg.InstanceID, OperationID: "startup-owner", ExpectedCredentialVersion: 1, ExpectedRecordVersion: 1, PublicKey: identitymodel.IdentityPublicKey(next[32:])}
	hash, err := codec.HashOwnerRotationBody(body)
	if err != nil {
		t.Fatal(err)
	}
	ownerReq := identitymodel.OwnerRotationRequest{Body: body, Authorization: command(body.OperationID, "owner.rotate.v1", hash, old)}
	ownerReq.NewOwnerProof.Message = ownerReq.Authorization.Message
	ownerReq.NewOwnerProof.Message.Header.KeyID = identitymodel.IdentityKeyID(body.PublicKey)
	ownerReq.NewOwnerProof.Message.Header.CredentialVersion = 2
	sign(&ownerReq.NewOwnerProof, next)
	if _, err = n.rotations.RotateOwner(ctx, ownerReq); err != nil {
		t.Fatal(err)
	}
	// loadCommandNode must also accept the transitional head before next use.
	if _, err = inspectCommandNode(ctx, n, f.cfg); err != nil {
		t.Fatal(err)
	}
	device := identitymodel.DeviceRotationBody{InstanceID: f.cfg.InstanceID, OperationID: "startup-device", DeviceID: initial.DeviceID, ExpectedCredentialVersion: 1, ExpectedRecordVersion: 1}
	hash, err = codec.HashDeviceRotationBody(device)
	if err != nil {
		t.Fatal(err)
	}
	password, err := secretmodel.NewSecretBytes([]byte(commandTestPassword))
	if err != nil {
		t.Fatal(err)
	}
	_, err = n.rotations.RotateDevice(ctx, identitymodel.DeviceRotationRequest{Body: device, Authorization: command(device.OperationID, "device.rotate.v1", hash, next), Password: password})
	password.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	if err = n.close(); err != nil {
		t.Fatal(err)
	}
	f.cfg.MinimumOwnerVersion = 2
	f.writeConfig(t)
	status, cancel, done := f.start(t, commandTestPassword)
	if !status.Ready || status.OwnerVersion != 2 || status.DeviceVersion != 2 || status.DeviceID != initial.DeviceID || status.DeviceKeyID == initial.DeviceKeyID || status.AuditKeyID != initial.AuditKeyID {
		t.Fatal("startup restored obsolete identity")
	}
	finishCommand(t, cancel, done)
}
