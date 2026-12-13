package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// This projection is only input to the pure Agent lifecycle rules. It never
// creates an authenticated principal or activates an Agent credential. MPC
// activation remains a later workflow; the wallet stays RECOVERY_LOCKED.
type policyAgentHistory struct {
	latest   *identity.AgentCredential
	subjects map[string]*identity.AgentCredential
	keys     map[policyAgentKey]*identity.AgentCredential
}
type policyAgentKey struct {
	agent string
	key   identity.SigningKeyID
}

func (h *policyAgentHistory) binding(wallet core.WalletRef, target policy.AgentBinding) (policy.BindingHistory, error) {
	f := policy.BindingHistoryFields{Wallet: wallet, TargetAgentID: target.AgentID, TargetKeyID: target.Key.KeyID, LatestBinding: h.latest, TargetLatest: h.subjects[target.AgentID], TargetKeyUse: h.keys[policyAgentKey{target.AgentID, target.Key.KeyID}]}
	if h.latest != nil && h.latest.Status == identity.CredentialActive {
		f.Active = h.latest
	}
	return policy.NewBindingHistory(f)
}
func (h *policyAgentHistory) remember(v identity.AgentCredential) {
	copy := v.Clone()
	h.subjects[v.Ref.AgentID] = &copy
	h.keys[policyAgentKey{v.Ref.AgentID, v.Key.KeyID}] = &copy
}
func (s *Sessions) policyHistory(ctx context.Context, tx storage.TxPorts, scope policy.Scope, target policy.AgentBinding) (model.Head, policy.Head, policy.BindingHistory, error) {
	recordHead := model.Head{Instance: s.d.Instance, Kind: model.PolicyRecord, ID: string(scope.Wallet.WalletID)}
	head := policy.Head{Scope: scope}
	agents := policyAgentHistory{subjects: map[string]*identity.AgentCredential{}, keys: map[policyAgentKey]*identity.AgentCredential{}}
	records, e := tx.Peering().History(ctx, s.d.Instance, model.PolicyRecord, string(scope.Wallet.WalletID))
	if e != nil && !errors.Is(e, core.ErrNotFound) {
		return recordHead, head, policy.BindingHistory{}, e
	}
	for _, r := range records {
		var st policyState
		if json.Unmarshal(r.Body.Payload, &st) != nil {
			return recordHead, head, policy.BindingHistory{}, core.ErrStorageFailure
		}
		m, e := s.d.Policies.DecodeSignedManifest(st.Manifest)
		if e != nil {
			return recordHead, head, policy.BindingHistory{}, core.ErrStorageFailure
		}
		f := m.Manifest.Fields()
		hash, e := s.d.Policies.HashManifest(m.Manifest)
		if e != nil || f.Scope != scope || f.PolicyVersion != r.Body.Version {
			return recordHead, head, policy.BindingHistory{}, core.ErrStorageFailure
		}
		transition, e := policy.CheckVersion(head, m.Manifest, hash)
		if e != nil || transition == policy.Unchanged {
			return recordHead, head, policy.BindingHistory{}, core.ErrStorageFailure
		}
		history, e := agents.binding(scope.Wallet, f.Agent)
		if e != nil {
			return recordHead, head, policy.BindingHistory{}, core.ErrStorageFailure
		}
		change, e := policy.PlanAgentBinding(history, f.Agent)
		if e != nil {
			return recordHead, head, policy.BindingHistory{}, core.ErrStorageFailure
		}
		writes, e := change.Stage(time.UnixMilli(int64(r.Body.UpdatedAt)).UTC())
		if e != nil {
			return recordHead, head, policy.BindingHistory{}, core.ErrStorageFailure
		}
		if writes.Retired != nil {
			agents.remember(*writes.Retired)
		}
		agents.remember(writes.Final)
		copy := writes.Final.Clone()
		agents.latest = &copy
		rh, e := s.d.PeerCodec.HashPeerRecord(r.Body)
		if e != nil {
			return recordHead, head, policy.BindingHistory{}, e
		}
		recordHead.Version, recordHead.Hash = r.Body.Version, rh
		head = policy.Head{Scope: scope, Version: f.PolicyVersion, Hash: hash}
	}
	history, e := agents.binding(scope.Wallet, target)
	return recordHead, head, history, e
}
