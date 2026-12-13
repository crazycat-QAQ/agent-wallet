//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func (r *identityRepository) GetLatestAgent(ctx context.Context, wallet core.WalletRef, agentID string) (identity.AgentCredential, error) {
	if !core.ValidToken(agentID, core.MaxIdentifierBytes) {
		return identity.AgentCredential{}, core.ErrInvalidArgument
	}
	return r.agentHistory(ctx, wallet, agentID, identity.SigningKeyID{})
}

func (r *identityRepository) GetLatestAgentBinding(ctx context.Context, wallet core.WalletRef) (identity.AgentCredential, error) {
	return r.agentHistory(ctx, wallet, "", identity.SigningKeyID{})
}

func (r *identityRepository) GetLatestAgentForKey(ctx context.Context, wallet core.WalletRef, agentID string, key identity.CredentialKey) (identity.AgentCredential, error) {
	if !core.ValidToken(agentID, core.MaxIdentifierBytes) || key.Validate() != nil {
		return identity.AgentCredential{}, core.ErrInvalidArgument
	}
	value, err := r.agentHistory(ctx, wallet, agentID, key.KeyID)
	if err != nil {
		return identity.AgentCredential{}, err
	}
	if value.Key != key {
		return identity.AgentCredential{}, core.ErrStorageFailure
	}
	return value, nil
}

// All SQL fragments are fixed; input values are parameters. The existing
// unique wallet/binding-version index is also the history ordering authority.
func (r *identityRepository) agentHistory(ctx context.Context, wallet core.WalletRef, agentID string, key identity.SigningKeyID) (result identity.AgentCredential, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if wallet.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if e := credentialWallet(ctx, tx, wallet); e != nil {
			return e
		}
		query := "SELECT " + agentColumns + " FROM main.agent_credentials WHERE instance_id=? AND wallet_id=?"
		args := []any{wallet.InstanceID, wallet.WalletID}
		if agentID != "" {
			query += " AND agent_id=?"
			args = append(args, agentID)
		}
		if key != (identity.SigningKeyID{}) {
			query += " AND key_id=?"
			args = append(args, key[:])
		}
		query += " ORDER BY binding_version DESC LIMIT 1"
		var e error
		result, e = scanAgent(tx.QueryRowContext(ctx, query, args...))
		if e != nil {
			return e
		}
		if result.Ref.Wallet != wallet || agentID != "" && result.Ref.AgentID != agentID || key != (identity.SigningKeyID{}) && result.Key.KeyID != key {
			return core.ErrStorageFailure
		}
		return nil
	})
	if err != nil {
		return identity.AgentCredential{}, err
	}
	return result.Clone(), nil
}
