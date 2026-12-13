package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type assetUsage struct {
	Contract  string      `json:"asset"`
	Decimals  uint8       `json:"decimals"`
	Single    evm.Uint256 `json:"per_transaction"`
	Window    evm.Uint256 `json:"per_window"`
	Used      evm.Uint256 `json:"used"`
	Reserved  evm.Uint256 `json:"reserved"`
	Available evm.Uint256 `json:"available"`
}

func (n *TaskParticipant) ownerUsage(c context.Context, tx storage.TxPorts, b m.Body, f policy.ManifestFields, out map[string]any) error {
	now := n.s.d.Now().UTC()
	snap, err := verifiedQuota(c, tx, quota.Scope{Environment: b.Environment, Wallet: b.WalletRef()})
	if err != nil {
		return err
	}
	chains := []map[string]any{}
	for _, r := range f.Rules.EVM {
		bal, err := quota.Available(f.Rules, snap, r.Selection, nil, now)
		if err != nil {
			return err
		}
		assets := []assetUsage{{"native", r.NativeMetadata.Decimals, r.NativeValue.PerTransaction, r.NativeValue.PerWindow, bal.Used.Native, bal.Reserved.Native, bal.Native}, {"gas", r.NativeMetadata.Decimals, r.GasBudget.PerTransaction, r.GasBudget.PerWindow, bal.Used.Gas, bal.Reserved.Gas, bal.Gas}}
		for _, t := range r.Tokens {
			a, err := quota.Available(f.Rules, snap, r.Selection, &evm.PolicyTokenUsage{Contract: t.Contract, Metadata: t.Metadata}, now)
			if err != nil {
				return err
			}
			contract, _ := t.Contract.Hex()
			assets = append(assets, assetUsage{contract, t.Metadata.Decimals, t.Amount.PerTransaction, t.Amount.PerWindow, a.Used.Token, a.Reserved.Token, a.Token})
		}
		chains = append(chains, map[string]any{"chain_id": r.Selection.Chain.Reference, "assets": assets, "window": f.Rules.Window, "transactions_remaining": strconv.FormatUint(bal.Transactions, 10), "outstanding_slots_remaining": strconv.FormatUint(bal.Outstanding, 10), "outstanding_slots_limit": strconv.FormatUint(r.MaxOutstanding, 10)})
	}
	out["as_of"] = now
	out["chains"] = chains
	out["policy_version"] = wrapperVersion(f.PolicyVersion)
	out["ledger_version"] = wrapperVersion(snap.Head.Version)
	if b.Action == "wallet.usage-detail" {
		entries := []map[string]any{}
		sort.Slice(snap.Entries, func(i, j int) bool { return snap.Entries[i].Ref.RequestID < snap.Entries[j].Ref.RequestID })
		for _, e := range snap.Entries {
			if e.Ref.RequestID <= b.AfterID {
				continue
			}
			if len(entries) == int(b.Limit) {
				out["next_after"] = entries[len(entries)-1]["request_id"]
				break
			}
			row, err := n.usageEntry(c, tx, e)
			if err != nil {
				return err
			}
			entries = append(entries, row)
		}
		out["entries"] = entries
	}
	return nil
}

func (n *TaskParticipant) usageEntry(c context.Context, tx storage.TxPorts, e quota.Entry) (map[string]any, error) {
	row := map[string]any{"request_id": e.Ref.RequestID, "address_id": e.Plan.Binding.AddressID, "address": e.Slot.Account.Address, "chain_id": e.Slot.Account.Chain.Reference, "state": e.State, "native_value": e.EVM.NativeValue, "gas_reserved_at_prepare": e.EVM.MaximumGasCost, "updated_at": e.UpdatedAt, "policy_version": wrapperVersion(e.PolicyVersion)}
	if t := e.EVM.Token; t != nil {
		row["token"] = t.Contract
		row["amount"] = t.Amount
		row["decimals"] = t.Metadata.Decimals
	} else {
		row["amount"] = e.EVM.NativeValue
		row["decimals"] = e.EVM.NativeMetadata.Decimals
	}
	if e.Settlement != nil {
		row["actual_gas_cost"] = e.Settlement.ActualGas
		row["receipt_success"] = e.Settlement.Success
		row["superseded"] = e.Settlement.Superseded
	}
	var hash [32]byte
	if n.s.d.Role == core.RolePolicy {
		if e.Source == "" || e.Source == quota.SourceVariant {
			record, err := tx.Peering().Get(c, e.Ref.Wallet.InstanceID, peering.SpendAuthorization, e.Ref.RequestID)
			if err != nil {
				return nil, err
			}
			var proof SignAuthorization
			if json.Unmarshal(record.Body.Payload, &proof) != nil || proof.Entry.Ref != e.Ref {
				return nil, core.ErrStorageFailure
			}
			row["agent_id"] = proof.Agent.AgentID
		}
		obs, err := tx.Quota().MPCObservation(c, e.Ref)
		if err == nil {
			hash = obs.TransactionHash
			row["chain_state"] = obs.State
		} else if !errors.Is(err, core.ErrNotFound) {
			return nil, err
		}
		if e.State == quota.Settled {
			rec, err := tx.Quota().MPCResolution(c, e.Ref)
			if err != nil {
				return nil, err
			}
			if rec.Final != nil {
				hash = rec.Final.TransactionHash
				row["winner_request_id"] = rec.Winner
			}
		}
	} else {
		if e.Source == "" {
			job, err := tx.Transactions().GetJob(c, e.Ref)
			if err != nil {
				return nil, err
			}
			row["agent_id"] = job.Agent.Credential.AgentID
		} else {
			variant, err := tx.Replacements().Get(c, e.Ref)
			if err != nil {
				return nil, err
			}
			if p := variant.Request.Proof.Agent; p != nil {
				row["agent_id"] = p.Message.AgentID
			}
		}
		nonce, _ := evm.NewNonce(e.Slot.Nonce)
		if e.State == quota.Settled {
			final, err := tx.Reconciliation().Finalized(c, e.Slot.Account, nonce)
			if errors.Is(err, core.ErrNotFound) {
				legacy, err := tx.Quota().Settlement(c, e.Ref)
				if err != nil {
					return nil, err
				}
				hash = legacy.EVM.TransactionHash
			} else if err != nil {
				return nil, err
			} else if final.Body.Slot != e.Slot {
				return nil, core.ErrScopeMismatch
			} else {
				hash = final.Body.EVM.TransactionHash
				if final.Body.Winner != nil {
					row["winner_request_id"] = final.Body.Winner.RequestID
				}
			}
		} else if e.State == quota.Exposed {
			obs, err := tx.Reconciliation().Latest(c, e.Slot.Account, nonce)
			if err == nil && obs.Slot == e.Slot {
				hash = obs.TransactionHash
				row["chain_state"] = obs.State
			} else if err != nil && !errors.Is(err, core.ErrNotFound) {
				return nil, err
			}
		}
	}
	if hash != [32]byte{} {
		row["transaction_hash"] = "0x" + hex.EncodeToString(hash[:])
	}
	return row, nil
}
