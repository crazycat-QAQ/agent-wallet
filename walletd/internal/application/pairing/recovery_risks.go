package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sort"
)

type riskVersion struct {
	ChainState  string      `json:"chain_state,omitempty"`
	ChainReason string      `json:"chain_reason,omitempty"`
	Request     string      `json:"request_id"`
	Session     string      `json:"session_id"`
	Plan        string      `json:"plan_hash"`
	State       quota.State `json:"state"`
	Native      string      `json:"native_value"`
	Gas         string      `json:"maximum_gas"`
	TxHash      string      `json:"tx_hash,omitempty"`
	Winner      string      `json:"winner,omitempty"`
	FinalBlock  uint64      `json:"finality_block,omitempty"`
}
type riskSlot struct {
	Chain    string        `json:"chain_id"`
	Sender   string        `json:"sender"`
	Nonce    uint64        `json:"nonce"`
	AtRisk   bool          `json:"at_risk"`
	Versions []riskVersion `json:"versions"`
}
type riskReport struct {
	BackgroundState string            `json:"background_state,omitempty"`
	Recovery        string            `json:"recovery_id"`
	Wallet          core.WalletID     `json:"wallet_id"`
	LedgerVersion   core.StateVersion `json:"ledger_version"`
	Groups          []riskSlot        `json:"groups"`
}

func (s *Sessions) RecoveryRisks(c context.Context, q peering.OwnerRequest) (out peering.Result, err error) {
	b := q.Body
	if s.d.Role != core.RolePolicy || b.Validate() != nil || b.Action != peering.RecoveryRisks || b.Instance != s.d.Instance || b.Environment != s.d.Environment || q.Proof.Message.Request.RequestID != string(b.OperationID) {
		return out, core.ErrScopeMismatch
	}
	hash, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return out, e
	}
	ref := core.WalletRef{InstanceID: b.Instance, WalletID: b.WalletID}
	p, e := s.ownerFor(c, q.Proof, "mpc.recovery.risks", hash, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID})
	if e != nil {
		return out, e
	}
	err = s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, p); e != nil {
			return e
		}
		rec, e := tx.DeviceRecovery().Get(c, ref)
		if e != nil {
			return e
		}
		if string(rec.Freeze.ID) != string(b.Payload) || rec.Freeze.Pair != b.PairingID || rec.Freeze.BindingVersion != b.Version {
			return core.ErrScopeMismatch
		}
		snap, e := verifiedQuota(c, tx, quota.Scope{Environment: b.Environment, Wallet: ref})
		if e != nil {
			return e
		}
		report := riskReport{Recovery: string(rec.Freeze.ID), Wallet: b.WalletID, LedgerVersion: snap.Head.Version, Groups: []riskSlot{}}
		check, x := tx.Recovery().Check(c, ref, "recovery", report.Recovery)
		if x == nil {
			report.BackgroundState = check.State
		} else if !errors.Is(x, core.ErrNotFound) {
			return x
		}

		type key struct {
			chain, sender string
			nonce         uint64
		}
		groups := map[key]int{}
		for _, entry := range snap.Entries {
			receipt, e := s.recoverySpendReceipt(c, tx, entry)
			if e != nil {
				return e
			}
			native, e := entry.EVM.NativeValue.Decimal()
			if e != nil {
				return e
			}
			gas, e := entry.EVM.MaximumGasCost.Decimal()
			if e != nil {
				return e
			}
			v := riskVersion{Request: entry.Ref.RequestID, Plan: hex.EncodeToString(entry.Plan.Hash[:]), Session: signSessionID(receipt.Proof.Message.Header.BodyHash), Native: native, Gas: gas, State: entry.State}
			sender, e := entry.Slot.Account.Address.Hex()
			if e != nil {
				return e
			}
			k := key{entry.Slot.Account.Chain.Reference, sender, entry.Slot.Nonce}
			i, ok := groups[k]
			if !ok {
				i = len(report.Groups)
				groups[k] = i
				report.Groups = append(report.Groups, riskSlot{Chain: k.chain, Sender: k.sender, Nonce: k.nonce})
			}
			switch entry.State {
			case quota.Exposed:
				observation, x := tx.Quota().MPCObservation(c, entry.Ref)
				if x == nil {
					v.ChainState = string(observation.State)
					v.ChainReason = string(observation.Reason)
				} else if !errors.Is(x, core.ErrNotFound) {
					return x
				}
				gate, e := tx.Quota().Exposure(c, entry.Ref)
				if e != nil {
					return e
				}
				if gate.Exposure.Receipt.Request.MPC == nil || gate.Exposure.Receipt.Request.MPC.SessionID != v.Session {
					return core.ErrScopeMismatch
				}
				d, e := tx.Peering().Get(c, s.d.Instance, peering.ResultDelivery, v.Request)
				if e == nil {
					var result delivery
					if json.Unmarshal(d.Body.Payload, &result) != nil || result.Scope.Session != v.Session || result.Scope.Plan != identity.MessageDigest(entry.Plan.Hash) || result.Exposure != identity.MessageDigest(gate.ExposureHash) || result.Expected == (identity.MessageDigest{}) {
						return core.ErrStorageFailure
					}
					v.TxHash = "0x" + hex.EncodeToString(result.Expected[:])
				} else if !errors.Is(e, core.ErrNotFound) {
					return e
				}
				report.Groups[i].AtRisk = true
			case quota.Reserved:
				report.Groups[i].AtRisk = true
			case quota.Released, quota.Settled:
				res, e := tx.Quota().MPCResolution(c, entry.Ref)
				if e != nil {
					return e
				}
				if res.Final != nil {
					v.Winner = res.Winner
					v.TxHash = "0x" + hex.EncodeToString(res.Final.TransactionHash[:])
					v.FinalBlock = res.Final.FinalityAnchor.Number
				}
			default:
				return core.ErrInvalidTransition
			}
			report.Groups[i].Versions = append(report.Groups[i].Versions, v)
		}
		sort.Slice(report.Groups, func(i, j int) bool {
			a, b := report.Groups[i], report.Groups[j]
			if a.Chain != b.Chain {
				return a.Chain < b.Chain
			}
			if a.Sender != b.Sender {
				return a.Sender < b.Sender
			}
			return a.Nonce < b.Nonce
		})
		raw, e := json.Marshal(report)
		if e != nil {
			return e
		}
		out = peering.Result{State: "RECOVERY_RISKS", Version: snap.Head.Version, Hash: report.Recovery, Payload: raw}
		return nil
	})
	return
}
func (s *Sessions) recoverySpendReceipt(c context.Context, tx storage.TxPorts, entry quota.Entry) (peering.SignedRecord, error) {
	r, e := tx.Peering().Get(c, s.d.Instance, peering.SpendAuthorization, entry.Ref.RequestID)
	if e != nil {
		return r, e
	}
	var v SignAuthorization
	if json.Unmarshal(r.Body.Payload, &v) != nil || v.Entry.Ref != entry.Ref || v.Entry.Plan != entry.Plan || v.Entry.Slot != entry.Slot {
		return r, core.ErrStorageFailure
	}
	return r, nil
}
