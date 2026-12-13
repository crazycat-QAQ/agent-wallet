package evm

import (
	"context"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Callers first validate explicit Preparation. This verifies the actual point
// mapping and copies every stable source field; it does not prove DB ownership.
func resolvedPlanHeader(ctx context.Context, source address.Record, p model.EIP1559Parameters) (model.PlanHeader, error) {
	sender, e := (PublicKeyAddressCodec{}).FromPublicKey(ctx, source.PublicKey[:])
	if e != nil {
		return model.PlanHeader{}, e
	}
	if sender != p.From {
		return model.PlanHeader{}, core.ErrScopeMismatch
	}
	s := source.Scope
	return model.PlanHeader{PlanVersion: model.PlanVersion, ParserVersion: model.ParserVersion, Binding: chain.PlanBinding{
		Selection: s.Selection, Wallet: s.Wallet, AddressID: source.Ref.AddressID, KeyRef: s.KeyRef, BackendID: s.BackendID, DerivationScheme: s.Scheme, DerivationPath: source.Path.String(), RootIdentityHash: s.RootIdentityHash,
	}}, nil
}
