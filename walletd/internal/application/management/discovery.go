package management

import (
	"context"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
)

func (s *Service) DiscoveryKey(ctx context.Context, id identity.SigningKeyID) (pub identity.IdentityPublicKey, err error) {
	// The Agent and Owner use independent sockets. Wait for an in-progress
	// Owner transaction before reading the key, within the storage admission limit.
	err = s.d.Store.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
		var e error
		key, e := tx.Identity().DiscoveryKey(tx.Context(), s.d.Instance, identity.AgentKeyLookup{KeyID: id})
		pub = key.PublicKey
		return e
	})
	return
}
func (s *Service) Discover(ctx context.Context, pub identity.IdentityPublicKey) ([]protocol.DiscoveryWallet, error) {
	return s.discover(ctx, pub, nil, false)
}
func (s *Service) DiscoverAddresses(ctx context.Context, pub identity.IdentityPublicKey, q protocol.AddressQuery) ([]protocol.DiscoveryWallet, error) {
	return s.discover(ctx, pub, &q, false)
}
func (s *Service) discover(ctx context.Context, pub identity.IdentityPublicKey, q *protocol.AddressQuery, details bool) ([]protocol.DiscoveryWallet, error) {
	id := identity.IdentityKeyID(pub)
	var result []protocol.DiscoveryWallet
	err := s.d.Store.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
		c := tx.Context()
		k, e := tx.Identity().DiscoveryKey(c, s.d.Instance, identity.AgentKeyLookup{KeyID: id})
		if e != nil {
			return e
		}
		if k.PublicKey != pub {
			return core.ErrAuthenticationFailed
		}
		wallets, e := tx.Identity().DiscoveryWallets(c, s.d.Instance, identity.AgentKeyLookup{KeyID: id})
		if e != nil {
			return e
		}
		for _, w := range wallets {
			ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: w}
			meta, e := tx.Wallets().Get(c, ref)
			if e != nil {
				return e
			}
			if meta.State != core.WalletActive && meta.State != core.WalletLocked {
				if meta.Mode == core.WalletMPC2of2 {
					return &core.PolicySyncPending{Reason: "WALLET_NOT_READY"}
				}
				continue
			}
			var f policy.ManifestFields
			if meta.Mode == core.WalletMPC2of2 {
				f, e = s.d.Pairings.DiscoveryPolicy(c, tx, ref, id)
				if errors.Is(e, core.ErrAuthorizationDenied) {
					return e
				}
			} else {
				a, x := tx.Identity().GetActiveAgent(c, ref)
				if errors.Is(x, core.ErrNotFound) {
					continue
				}
				if x != nil {
					return x
				}
				if a.Key.PublicKey != pub {
					continue
				}
				f, e = s.localAgentPolicy(c, tx, ref, a)
			}
			if e != nil {
				return e
			}
			now := identity.MessageTime(s.d.Now().UnixMilli())
			if f.Agent.Key.PublicKey != pub || f.Agent.Status != identity.CredentialActive || now < f.NotBefore || now >= f.ExpiresAt || !slices.Contains(f.Agent.Scopes, "wallet.read") {
				continue
			}
			if len(result) > 0 {
				return core.ErrBindingConflict
			}
			view := publicWallet(f, meta.Mode)
			if details {
				setSpendingRules(&view, f)
			}
			if q != nil {
				if q.Wallet != "" && string(w) != q.Wallet {
					return core.ErrAuthorizationDenied
				}
				page, err := readAddresses(c, tx, ref, f, *q)
				if err != nil {
					return err
				}
				view.Addresses = &page
			}
			result = append(result, view)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
func (s *Service) walletLeases(ctx context.Context, ref core.WalletRef, mpc bool) core.WalletLeaseView {
	view := core.WalletLeaseView{Local: s.d.ReadWalletLease(ctx, ref)}
	if mpc {
		policy, _ := s.TaskParticipant().PeerWalletLease(ctx, ref, "")
		view.Policy = &policy
	}
	return view
}

func (s *Service) DiscoverLeases(ctx context.Context, pub identity.IdentityPublicKey) ([]protocol.DiscoveryWallet, error) {
	return s.DiscoverDetails(ctx, pub, false)
}
func (s *Service) DiscoverDetails(ctx context.Context, pub identity.IdentityPublicKey, rules bool) ([]protocol.DiscoveryWallet, error) {
	wallets, err := s.Discover(ctx, pub)
	if err != nil || len(wallets) == 0 {
		return wallets, err
	}
	w := &wallets[0]
	view := s.walletLeases(ctx, core.WalletRef{InstanceID: s.d.Instance, WalletID: core.WalletID(w.ID)}, w.Mode == string(core.WalletMPC2of2))
	// Recheck the readable scope after the peer round trip.
	current, err := s.discover(ctx, pub, nil, rules)
	if err != nil {
		return nil, err
	}
	if len(current) != 1 || current[0].ID != w.ID || current[0].Binding != w.Binding || current[0].Policy != w.Policy {
		return nil, core.ErrBindingConflict
	}
	current[0].Leases = &view
	return current, nil
}

func publicWallet(f policy.ManifestFields, mode core.WalletMode) protocol.DiscoveryWallet {
	w := protocol.DiscoveryWallet{ID: string(f.Scope.Wallet.WalletID), Mode: string(mode), Agent: f.Agent.AgentID, Credential: fmt.Sprint(f.Agent.CredentialVersion), Binding: fmt.Sprint(f.Agent.BindingVersion), Policy: fmt.Sprint(f.PolicyVersion), Actions: f.Agent.Scopes, Chains: []protocol.DiscoveryChain{}}
	unit := func(u evm.PolicyAssetMetadata) protocol.DiscoveryUnit {
		return protocol.DiscoveryUnit{Decimals: u.Decimals, Version: fmt.Sprint(u.Version)}
	}
	for _, r := range f.Rules.EVM {
		c := protocol.DiscoveryChain{Namespace: r.Selection.Chain.Namespace, ID: r.Selection.Chain.Reference, Profile: r.Selection.Profile.ID, Rules: int(r.Selection.Profile.RulesVersion), Fee: string(r.FeeContract), Native: unit(r.NativeMetadata), Tokens: []protocol.DiscoveryToken{}}
		for _, t := range r.Tokens {
			contract, _ := t.Contract.Hex()
			c.Tokens = append(c.Tokens, protocol.DiscoveryToken{Contract: contract, Unit: unit(t.Metadata)})
		}
		w.Chains = append(w.Chains, c)
	}
	return w
}

func (s *Service) localAgentPolicy(c context.Context, tx storage.TxPorts, ref core.WalletRef, a identity.AgentCredential) (policy.ManifestFields, error) {
	return auth.VerifiedLocalAgentPolicy(c, tx, s.d.PolicySignatures, s.d.Environment, ref, a)
}

func readAddresses(c context.Context, tx storage.TxPorts, ref core.WalletRef, f policy.ManifestFields, q protocol.AddressQuery) ([]protocol.PublicAddress, error) {
	for _, rule := range f.Rules.EVM {
		network := rule.Selection.Chain
		if network.Reference != q.Chain {
			continue
		}
		var rows []address.Record
		var err error
		if q.ID != "" || q.Address != "" {
			if q.After != "" || q.ID != "" && q.Address != "" {
				return nil, core.ErrInvalidArgument
			}
			var row address.Record
			if q.ID != "" {
				row, err = tx.Addresses().Get(c, address.Ref{Wallet: ref, AddressID: q.ID})
			} else {
				row, err = tx.Addresses().FindByAddress(c, ref.InstanceID, network, q.Address)
			}
			if err == nil && row.Ref.Wallet == ref {
				rows = []address.Record{row}
			}
			if errors.Is(err, core.ErrNotFound) {
				err = nil
			}
		} else {
			rows, err = tx.Addresses().ListChain(c, ref, network, model.PageRequest{AfterID: q.After, Limit: 100})
		}
		if err != nil {
			return nil, err
		}
		out := []protocol.PublicAddress{}
		for _, row := range rows {
			if row.Scope.Selection == rule.Selection {
				out = append(out, protocol.PublicAddress{ID: string(row.Ref.AddressID), Address: row.NormalizedAddress, Chain: network.Reference})
			}
		}
		return out, nil
	}
	return nil, core.ErrAuthorizationDenied
}

func setSpendingRules(view *protocol.DiscoveryWallet, f policy.ManifestFields) {
	view.Validity = &protocol.PolicyValidity{From: int64(f.NotBefore), Until: int64(f.ExpiresAt)}
	for i, r := range f.Rules.EVM {
		rules := &protocol.SpendingRules{AllowNative: r.AllowNativeTransfer, Recipients: append([]evm.Address{}, r.Recipients...), Denied: append([]evm.Address{}, r.DeniedRecipients...), Trusted: []protocol.PublicTrust{},
			Native: protocol.PublicLimit{Single: r.NativeValue.PerTransaction, Window: r.NativeValue.PerWindow},
			Fees:   evm.FeePolicyView{MaxGasLimit: r.Fees.MaxGasLimit, MaxFee: r.Fees.MaxFeePerGas, MaxTip: r.Fees.MaxPriorityFeePerGas, BudgetPerTransaction: r.GasBudget.PerTransaction, BudgetPerWindow: r.GasBudget.PerWindow, Window: string(f.Rules.Window), FeeContract: r.FeeContract}}
		for _, t := range r.TrustedCalls {
			rules.Trusted = append(rules.Trusted, protocol.PublicTrust{Contract: t.Contract, Methods: t.Methods, Accounting: t.Accounting})
		}
		view.Chains[i].Spending = rules
		for j, t := range r.Tokens {
			view.Chains[i].Tokens[j].Amount = &protocol.PublicLimit{Single: t.Amount.PerTransaction, Window: t.Amount.PerWindow}
		}
	}
}
