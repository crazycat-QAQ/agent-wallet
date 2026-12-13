package wallet

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// LocalHDDeriveRequest is a trusted internal request, not a transport DTO or
// path-policy approval. Chain/address policy and signing gates remain separate.
type LocalHDDeriveRequest struct {
	Root      RootKeyBinding
	BackendID string
	Path      DerivationPath
	Lease     secretmodel.WalletUnlockLease
}

func (r LocalHDDeriveRequest) Validate() error {
	if r.Root.Validate() != nil || r.BackendID != LocalHDBackendID || r.Path.Validate() != nil || r.Lease.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	if r.Lease.Ref != r.Root.Ref {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

// DerivedPublicKey contains a detached compressed public point. No child chain
// code, extended-key serialization, secret or bearer capability is returned.
type DerivedPublicKey struct {
	Root      RootKeyBinding
	Path      DerivationPath
	Curve     string
	PublicKey [33]byte
}

// Validate checks public shape only; the adapter validates the curve point.
func (k DerivedPublicKey) Validate() error {
	if k.Root.Validate() != nil || k.Path.Validate() != nil || k.Curve != LocalHDCurve || (k.PublicKey[0] != 2 && k.PublicKey[0] != 3) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}
