package pairing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"sync"
	"time"
)

// The signed policy supplies the chain/profile candidates for this wallet.
type walletReadiness struct {
	config     identity.MessageDigest
	selections []chain.Selection
}

func (s *Sessions) readyConfig(c context.Context, tx storage.TxPorts, ref core.WalletRef) (walletReadiness, error) {
	var zero walletReadiness
	w, e := tx.Wallets().Get(c, ref)
	if e != nil || w.State != core.WalletActive {
		return zero, core.ErrWalletLocked
	}
	locked, e := tx.Refresh().Locked(c, ref)
	if e != nil || locked {
		return zero, core.ErrWalletCreationUncertain
	}
	if s.d.Role == core.RolePolicy {
		if e = tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); e != nil {
			return zero, e
		}
		if _, e = tx.Journal().Head(c, audit.Chain{Wallet: ref, Environment: s.d.Environment, Actor: core.RolePolicy}); e != nil {
			return zero, e
		}
		if _, e = tx.Quota().Snapshot(c, quota.Scope{Wallet: ref, Environment: s.d.Environment}); e != nil {
			return zero, e
		}
	}
	_, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
	if e != nil {
		return zero, e
	}
	fields, e := s.SigningPolicy(c, tx, ref, mat.Config)
	if e != nil {
		return zero, e
	}
	result := walletReadiness{config: mat.Config}
	for _, rule := range fields.Rules.EVM {
		if s.d.Networks.Check(rule.Selection, evm.PolicyUsage{FeeContract: rule.FeeContract, NativeMetadata: rule.NativeMetadata}) == nil {
			result.selections = append(result.selections, rule.Selection)
		}
	}
	return result, nil
}

// checkPeerReadiness runs the network probes after releasing the SQLite transaction.
func (s *Sessions) checkPeerReadiness(ctx context.Context, q p.Command) (p.Result, error) {
	var snapshot walletReadiness
	var walletErr error
	err := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if err := s.peerWalletCurrent(tx.Context(), tx, q); err != nil {
			return err
		}
		snapshot, walletErr = s.readyConfig(tx.Context(), tx, core.WalletRef{InstanceID: s.d.Instance, WalletID: q.WalletID})
		return nil
	})
	if err != nil {
		return p.Result{}, err
	}
	if walletErr != nil || snapshot.config != identity.MessageDigest(q.Payload) || s.d.ReadyRPCs == nil {
		return p.Result{State: "NOT_READY"}, nil
	}
	ready := s.d.ReadyRPCs(ctx, snapshot.selections)
	if len(ready) == 0 {
		return p.Result{State: "NOT_READY"}, nil
	}
	payload, err := json.Marshal(ready)
	return p.Result{State: "READY", Payload: payload}, err
}

func (n *TaskParticipant) PeerWalletLease(ctx context.Context, ref core.WalletRef, request string) (core.NodeLeaseView, string) {
	view, state := n.PeerPaymentObservation(ctx, ref, request)
	return view.NodeLeaseView, state
}

type PeerPaymentView struct {
	core.NodeLeaseView
	SigningMS   *int64 `json:"policy_mpc_signing_ms,omitempty"`
	Finality    string `json:"finality_rule,omitempty"`
	ReservedFee string `json:"reserved_fee_wei,omitempty"`
}

func (n *TaskParticipant) PeerPaymentObservation(ctx context.Context, ref core.WalletRef, request string) (PeerPaymentView, string) {
	res, err := n.paymentPeer(ctx, ref, p.LeaseProbe, []byte(request))
	var view PeerPaymentView
	if err != nil || (res.State != "OBSERVED" && res.State != "NO_RESERVATION" && res.State != "RESERVATION_RECORDED") ||
		json.Unmarshal(res.Payload, &view) != nil || view.Instance != "UNSEALED" || (view.Wallet != "LOCKED" && view.Wallet != "UNLOCKED") {
		unknown := core.UnknownLease()
		n.s.observationMu.RLock()
		unknown.LastVerifiedAt = n.s.leaseTimes[ref]
		n.s.observationMu.RUnlock()
		return PeerPaymentView{NodeLeaseView: unknown}, "UNKNOWN"
	}
	n.s.observationMu.Lock()
	n.s.leaseTimes[ref] = max(n.s.leaseTimes[ref], view.ObservedAt)
	n.s.observationMu.Unlock()
	return view, res.State
}

func (n *TaskParticipant) ProbeWallet(ctx context.Context, ref core.WalletRef) string {
	s := n.s
	if ref.InstanceID != s.d.Instance {
		return "SCOPE_MISMATCH"
	}
	h, e := n.device(ctx)
	if e != nil {
		return "INSTANCE_SEALED"
	}
	defer h.Destroy()
	var pair base.Authorization
	var version core.StateVersion
	var snapshot walletReadiness
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		var e error
		snapshot, e = s.readyConfig(c, tx, ref)
		if e != nil {
			return e
		}
		row, e := tx.Peering().Get(c, ref.InstanceID, p.WalletBinding, string(ref.WalletID))
		if e != nil {
			return e
		}
		_, st, e := s.activeWallet(c, tx, row.Body.PairingID, ref.WalletID)
		if e != nil {
			return e
		}
		version = st.Binding.Version
		pair, e = s.approval(c, tx, row.Body.PairingID, h.Identity())
		return e
	})
	if e != nil {
		return "WALLET_NOT_READY"
	}
	if s.d.ReadyRPCs == nil {
		return "RPC_UNAVAILABLE"
	}
	if s.d.Role == core.RolePolicy {
		if len(s.d.ReadyRPCs(ctx, snapshot.selections)) == 0 {
			return "RPC_UNAVAILABLE"
		}
		return "READY"
	}
	profile := string(pair.Devices.Policy.Instance)
	if r, ok := s.caller.(interface{ ProfileFor(string) string }); ok {
		profile = r.ProfileFor(profile)
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	at := identity.MessageTime(s.d.Now().UnixMilli())
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	// A and B check their approved endpoints within the same probe window.
	var local []chain.Selection
	var wg sync.WaitGroup
	wg.Go(func() { local = s.d.ReadyRPCs(ctx, snapshot.selections) })
	defer func() { cancel(); wg.Wait() }()
	res, _, e := s.callWithin(ctx, h, pair, p.Command{WalletID: ref.WalletID, Version: version, Profile: profile, OperationID: core.OperationID(hex.EncodeToString(nonce[:]))}, p.ReadyProbe, snapshot.config[:], at, at+5000)
	if e != nil {
		return "PEER_UNAVAILABLE"
	}
	var peer []chain.Selection
	if res.State != "READY" || json.Unmarshal(res.Payload, &peer) != nil || len(peer) == 0 || len(peer) > policy.MaxPolicyChains {
		return "PEER_NOT_READY"
	}
	wg.Wait()
	for _, sel := range local {
		if slices.Contains(peer, sel) {
			return "READY"
		}
	}
	return "RPC_UNAVAILABLE"
}

func (n *TaskParticipant) paymentPeer(ctx context.Context, ref core.WalletRef, action p.Action, payload []byte) (p.Result, error) {
	s := n.s

	ctx, cancel := context.WithTimeout(storage.PeerAdmission(ctx), 3*time.Second)
	defer cancel()
	h, err := n.device(ctx)
	if err != nil {
		return p.Result{}, err
	}
	defer h.Destroy()
	pair, err := n.signingPair(ctx, h, ref)
	if err != nil {
		return p.Result{}, err
	}
	var version core.StateVersion
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, st, err := s.activeWallet(tx.Context(), tx, pair.PairingID, ref.WalletID)
		version = st.Binding.Version
		return err
	})
	if err != nil {
		return p.Result{}, err
	}
	profile := string(pair.Devices.Policy.Instance)
	if r, ok := s.caller.(interface{ ProfileFor(string) string }); ok {
		profile = r.ProfileFor(profile)
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return p.Result{}, err
	}
	at := identity.MessageTime(s.d.Now().UnixMilli())
	res, _, err := s.callWithin(ctx, h, pair, p.Command{WalletID: ref.WalletID, Version: version, Profile: profile, OperationID: core.OperationID(hex.EncodeToString(nonce[:]))}, action, payload, at, at+5000)
	return res, err
}
