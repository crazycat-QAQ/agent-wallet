package management

import (
	"bytes"
	"context"
	"encoding/json"
	addressapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) agent(ctx context.Context, proof identity.SignedAgentRequest, action identity.APIAction, resource identity.MessageResource, hash identity.MessageDigest) (identity.PrincipalContext, error) {
	rule, ok := action.Permission()
	if !ok || proof.Message.Header.BodyHash != hash || proof.Message.Header.BodyType != rule.BodyType || proof.Message.Header.Environment != s.d.Environment || resource.InstanceID != s.d.Instance {
		return nil, core.ErrAuthenticationFailed
	}
	p, e := s.d.Auth.VerifyAgentRequest(ctx, proof)
	if e != nil {
		return nil, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, action, resource); e != nil {
		return nil, e
	}
	return p, nil
}
func (s *Service) Derive(ctx context.Context, b address.DeriveBody, proof identity.SignedAgentRequest) (address.DeriveResult, error) {
	if s == nil || ctx == nil || b.Validate() != nil || b.Environment != s.d.Environment || b.Wallet.InstanceID != s.d.Instance || proof.Message.Request.RequestID != string(b.OperationID) {
		return address.DeriveResult{}, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return address.DeriveResult{}, e
	}
	defer s.leave()
	h, e := s.d.DeriveCodec.HashDerivation(b)
	if e != nil {
		return address.DeriveResult{}, e
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Wallet.InstanceID, WalletID: b.Wallet.WalletID}
	p, e := s.agent(ctx, proof, identity.ActionAddressDerive, resource, h)
	if e != nil {
		return address.DeriveResult{}, e
	}
	commit := deriveCommit{s: s, b: b, p: p, hash: h}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), b.Wallet)
		if e != nil {
			return e
		}
		commit.mpc = w.Mode == core.WalletMPC2of2
		if !commit.mpc && w.Mode != core.WalletLocalHD {
			return core.ErrAuthorizationDenied
		}
		return commit.checkSelection(tx)
	})
	if e != nil {
		return address.DeriveResult{}, e
	}
	provider := s.d.Addresses
	q := addressapp.Request{Wallet: b.Wallet, Selection: b.Selection, OperationID: b.OperationID}
	if commit.mpc {
		provider = s.d.MPCAddresses
	} else {
		var ok bool
		q.Lease, ok = s.wallets[b.Wallet]
		if !ok {
			return address.DeriveResult{}, core.ErrWalletLocked
		}
	}
	out, e := provider.DeriveAddressRecorded(ctx, q, commit)
	if e != nil {
		return address.DeriveResult{}, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionAddressDerive, resource); e != nil {
		return address.DeriveResult{}, e
	}
	return out.PublicResult(), nil
}

type deriveCommit struct {
	s    *Service
	b    address.DeriveBody
	p    identity.PrincipalContext
	hash identity.MessageDigest
	mpc  bool
}

func (c deriveCommit) checkSelection(tx storage.TxPorts) error {
	ctx := tx.Context()
	if c.mpc {
		if c.s.d.Pairings == nil || c.s.d.MPCAddresses == nil {
			return core.ErrAuthorizationUnavailable
		}
		return c.s.d.Pairings.CheckAddressSelection(ctx, tx, c.b.Wallet, c.b.Selection)
	}
	f, err := c.s.d.Auth.CurrentLocalAgentPolicy(ctx, tx, c.p, c.b.Wallet)
	if err != nil {
		return err
	}
	for _, rule := range f.Rules.EVM {
		if rule.Selection == c.b.Selection {
			return nil
		}
	}
	return core.ErrAuthorizationDenied
}

func (c deriveCommit) CommitAddress(ctx context.Context, effect func(storage.TxPorts) (address.Record, error)) (address.Record, error) {
	result, e := c.s.d.Replay.Execute(ctx, c.p, identity.ReplayExecution{OperationID: c.b.OperationID, BodyType: "address.derive.v1", BodyHash: c.hash}, func(_ context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := c.checkSelection(tx); e != nil {
			return nil, e
		}
		v, e := effect(tx)
		if e != nil {
			return nil, e
		}
		return json.Marshal(v.PublicResult())
	})
	if e != nil {
		return address.Record{}, e
	}
	var record address.Record
	e = c.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := c.checkSelection(tx); e != nil {
			return e
		}
		var e error
		record, e = tx.Addresses().GetByOperation(tx.Context(), c.b.Wallet.InstanceID, c.b.OperationID)
		return e
	})
	if e != nil {
		return address.Record{}, e
	}
	encoded, e := json.Marshal(record.PublicResult())
	if e != nil || record.Ref.Wallet != c.b.Wallet || record.Scope.Selection != c.b.Selection || !bytes.Equal(encoded, result.Operation.Result) {
		return address.Record{}, core.ErrStorageFailure
	}
	return record, nil
}
