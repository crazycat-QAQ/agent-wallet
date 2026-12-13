//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	canon "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Historical confirmations may outlive the current Agent generation. Look up
// the original public key in the verified Device-signed policy history.
func confirmationAgent(ctx context.Context, tx *sql.Tx, j job.Job, current bool) (identity.AgentCredential, error) {
	if j.Binding.BackendID != wallet.MPCBackendID {
		return getAgent(ctx, tx, j.Agent.Credential)
	}
	history, err := readPeerHistory(ctx, tx, j.Ref.Wallet.InstanceID, peering.PolicyRecord, string(j.Ref.Wallet.WalletID))
	if err != nil {
		return identity.AgentCredential{}, err
	}
	codec, err := canon.NewPolicyManifestCodec()
	if err != nil {
		return identity.AgentCredential{}, err
	}
	if current {
		history = history[len(history)-1:]
	}
	for i := len(history) - 1; i >= 0; i-- {
		r := history[i]
		var st struct {
			Manifest  []byte
			Authority core.NodeRole
		}
		if json.Unmarshal(r.Body.Payload, &st) != nil || st.Authority != core.RoleLocal {
			return identity.AgentCredential{}, core.ErrStorageFailure
		}
		m, err := codec.DecodeSignedManifest(st.Manifest)
		if err != nil {
			return identity.AgentCredential{}, err
		}
		f := m.Manifest.Fields()
		if f.Scope.Wallet.WalletID != j.Ref.Wallet.WalletID || f.Scope.KeyRef != j.Binding.KeyRef || f.Scope.Environment != j.Ref.Environment || f.PolicyVersion != r.Body.Version {
			return identity.AgentCredential{}, core.ErrScopeMismatch
		}
		a := f.Agent
		if a.AgentID == j.Agent.Credential.AgentID && a.Key.KeyID == j.Agent.KeyID && a.BindingVersion == j.Agent.BindingVersion && a.CredentialVersion == j.Agent.Credential.CredentialVersion {
			at := time.UnixMilli(int64(r.Body.UpdatedAt)).UTC()
			return identity.AgentCredential{Ref: j.Agent.Credential, Key: a.Key, BindingVersion: a.BindingVersion, Scopes: a.Scopes, Status: a.Status, RecordVersion: core.RecordVersion{Version: f.PolicyVersion, CreatedAt: at, UpdatedAt: at}}, nil
		}
	}
	return identity.AgentCredential{}, core.ErrAuthorizationDenied
}
