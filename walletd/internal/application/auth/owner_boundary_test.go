//go:build linux || darwin

package auth

import (
	"context"
	"crypto/ed25519"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

func TestOwnerRotationReplayRejectsChangedBodyWithoutConsumingProof(t *testing.T) {
	f := newAuthenticationFixture(t)
	ctx := context.Background()
	key := authenticationPrivate(t, 61)
	public := publicCredential(key)
	body := identitymodel.OwnerRotationBody{InstanceID: testInstance, OperationID: "owner-rotation", ExpectedCredentialVersion: 1, ExpectedRecordVersion: 1, PublicKey: public.PublicKey}
	codec := f.s.codec.(protocolports.CredentialRotationCodec)
	hash, e := codec.HashOwnerRotationBody(body)
	expect(t, e, nil)
	command := f.ownerProof(t)
	command.Message.Header.BodyType = "owner.rotate.v1"
	command.Message.Header.BodyHash = hash
	command.Message.Request = identitymodel.RequestBinding{RequestID: "owner-rotation", IdempotencyKey: "owner-rotation"}
	digest, e := f.s.codec.HashOwnerCommand(command.Message)
	expect(t, e, nil)
	command.Signature = identitymodel.MessageSignature(ed25519.Sign(f.owner, digest[:]))
	p, e := f.s.VerifyOwnerCommand(ctx, command)
	expect(t, e, nil)
	proof := command
	proof.Message.Header.KeyID = public.KeyID
	proof.Message.Header.CredentialVersion = 2
	digest, e = f.s.codec.HashOwnerCommand(proof.Message)
	expect(t, e, nil)
	proof.Signature = identitymodel.MessageSignature(ed25519.Sign(key, digest[:]))
	r := identitymodel.CredentialRotationRecord{Ref: identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: body.OperationID}, Subject: identitymodel.ReplaySubject{InstanceID: testInstance, Kind: identitymodel.PrincipalOwner, PrincipalID: string(testInstance), CredentialVersion: 2}, OwnerBody: body, Authorization: command, NewOwnerProof: proof, PublicKey: public.PublicKey, KeyID: public.KeyID, CommandHash: p.SigningHash(), ProofHash: p.ProofHash(), CreatedAt: f.time}
	expect(t, r.Validate(), nil)
	// Everything except the signed Owner body commitment remains shape-valid:
	// an independently owned proposed key even proves possession successfully.
	other := authenticationPrivate(t, 62)
	otherPublic := publicCredential(other)
	r.OwnerBody.PublicKey = otherPublic.PublicKey
	r.PublicKey = otherPublic.PublicKey
	r.KeyID = otherPublic.KeyID
	r.NewOwnerProof.Message.Header.KeyID = otherPublic.KeyID
	digest, e = f.s.codec.HashOwnerCommand(r.NewOwnerProof.Message)
	expect(t, e, nil)
	r.NewOwnerProof.Signature = identitymodel.MessageSignature(ed25519.Sign(other, digest[:]))
	expect(t, r.Validate(), nil)
	g, e := NewReplayGuard(f.store, f.s.opts)
	expect(t, e, nil)
	g.now = f.s.now
	transition, e := NewOwnerRotationReplay(g, f.s.codec, codec, f.s.signatures)
	expect(t, e, nil)
	var parent storagemodel.InstanceMetadata
	var owner identitymodel.OwnerCredential
	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		parent, e = tx.Instances().Get(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		owner, e = tx.Identity().GetActiveOwner(tx.Context(), testInstance)
		return e
	}), nil)
	called := false
	_, e = transition.Execute(ctx, p, replayInput(p, "owner-rotation"), parent, owner, r, func(context.Context, storageports.TxPorts, domaincore.OperationRef) ([]byte, error) {
		called = true
		return []byte("invalid"), nil
	})
	if e == nil || called {
		t.Fatal("changed body bypassed the closed Owner transition gate")
	}
	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		head, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e == nil && head.Sequence != 1 {
			t.Fatal("failed transition consumed proof")
		}
		return e
	}), nil)
	_, e = f.s.CurrentOwner(ctx, nil, p)
	expect(t, e, domaincore.ErrInvalidArgument)
	_, e = f.s.CurrentOwner(ctx, nil, &forgedReplayPrincipal{})
	expect(t, e, domaincore.ErrInvalidArgument)
	_, e = f.s.CurrentOwner(ctx, publicAuthenticationTx{}, &forgedReplayPrincipal{})
	expect(t, e, domaincore.ErrAuthenticationFailed)
}
