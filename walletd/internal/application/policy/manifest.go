// Package policy verifies Owner-signed manifest proposals against trusted
// snapshots. Persistence, activation and Agent enrollment are separate uses.
package policy

import (
	"context"
	"reflect"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

// Authority must come from a trusted, consistent credential/policy lookup.
// Head.Scope identifies the expected original Wallet, environment and KeyRef.
// Owner is the CURRENT credential, not a public key embedded in the proposal.
// The caller must recheck this snapshot in the eventual activation transaction.
type Authority struct {
	Head  policymodel.Head
	Owner identitymodel.OwnerCredential
}

// Verification is evidence about this snapshot only, not a Principal, signing
// permit or proof that an activation transaction has committed.
type Verification struct {
	Hash       policymodel.ManifestHash
	Transition policymodel.Transition
}

type ManifestVerifier struct {
	codec      protocolports.PolicyManifestCodec
	signatures protocolports.PolicyManifestSignatures
	now        func() time.Time
}

func nilDependency(v any) bool {
	if v == nil {
		return true
	}
	switch reflect.ValueOf(v).Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return reflect.ValueOf(v).IsNil()
	}
	return false
}

func NewManifestVerifier(codec protocolports.PolicyManifestCodec, signatures protocolports.PolicyManifestSignatures, now func() time.Time) (*ManifestVerifier, error) {
	if nilDependency(codec) || nilDependency(signatures) || now == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &ManifestVerifier{codec: codec, signatures: signatures, now: now}, nil
}

func (v *ManifestVerifier) Verify(ctx context.Context, signed policymodel.SignedManifest, authority Authority) (result Verification, err error) {
	defer func() {
		if recover() != nil {
			err = domaincore.ErrAuthorizationUnavailable
		}
		if err != nil {
			result = Verification{}
		}
	}()
	if v == nil || v.codec == nil || v.signatures == nil || v.now == nil {
		return result, domaincore.ErrAuthorizationUnavailable
	}
	if ctx == nil {
		return result, domaincore.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if authority.Head.Validate() != nil || authority.Owner.Validate() != nil {
		return result, domaincore.ErrAuthorizationUnavailable
	}
	if signed.Validate() != nil {
		return result, domaincore.ErrAuthorizationDenied
	}
	f := signed.Manifest.Fields()
	if f.Scope != authority.Head.Scope || authority.Owner.Ref.InstanceID != f.Scope.Wallet.InstanceID ||
		authority.Owner.Status != identitymodel.CredentialActive || authority.Owner.Ref.CredentialVersion != f.OwnerCredentialVersion ||
		authority.Owner.Key.KeyID != f.OwnerKeyID {
		return result, domaincore.ErrAuthorizationDenied
	}
	started := v.now()
	if err = validAt(started, f); err != nil {
		return result, err
	}
	if err = v.signatures.VerifyPolicyManifest(ctx, authority.Owner.Key.PublicKey, signed); err != nil {
		if cancelled := ctx.Err(); cancelled != nil {
			return result, cancelled
		}
		switch err {
		case domaincore.ErrIdentitySignatureInvalid, domaincore.ErrIdentityKeyMismatch, domaincore.ErrInvalidIdentityPublicKey, domaincore.ErrInvalidArgument:
			return result, domaincore.ErrAuthorizationDenied
		default:
			return result, domaincore.ErrAuthorizationUnavailable
		}
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	hash, err := v.codec.HashManifest(signed.Manifest)
	if cancelled := ctx.Err(); cancelled != nil {
		return result, cancelled
	}
	if err != nil || hash == (policymodel.ManifestHash{}) {
		return result, domaincore.ErrAuthorizationUnavailable
	}
	transition, err := policymodel.CheckVersion(authority.Head, signed.Manifest, hash)
	if err != nil {
		return result, err
	}
	finished := v.now()
	if err = validAt(finished, f); err != nil {
		return result, err
	}
	if finished.Before(started) {
		return result, domaincore.ErrAuthorizationUnavailable
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	return Verification{Hash: hash, Transition: transition}, nil
}

func validAt(now time.Time, f policymodel.ManifestFields) error {
	if !domaincore.ValidTime(now) || now.UnixMilli() <= 0 {
		return domaincore.ErrAuthorizationUnavailable
	}
	ms := identitymodel.MessageTime(now.UnixMilli())
	if ms < f.NotBefore || ms >= f.ExpiresAt {
		return domaincore.ErrAuthorizationDenied
	}
	return nil
}
