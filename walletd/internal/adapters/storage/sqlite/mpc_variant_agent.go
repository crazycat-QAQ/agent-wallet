//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"time"
)

// Re-verify the Owner-signed manifest for historical replacement proofs.
// Live authorization uses only the current head, also checked by the caller.
func replacementAgent(ctx context.Context, tx *sql.Tx, ref identity.AgentCredentialRef, live bool) (identity.AgentCredential, error) {
	host, e := requireInstance(ctx, tx, ref.Wallet.InstanceID)
	if e != nil {
		return identity.AgentCredential{}, e
	}
	w, e := readWallet(ctx, tx, ref.Wallet, host)
	if e != nil {
		return identity.AgentCredential{}, e
	}
	if w.Mode != core.WalletMPC2of2 {
		return getAgent(ctx, tx, ref)
	}
	history, e := readPeerHistory(ctx, tx, ref.Wallet.InstanceID, peering.PolicyRecord, string(ref.Wallet.WalletID))
	if e != nil {
		return identity.AgentCredential{}, e
	}
	if len(history) == 0 {
		return identity.AgentCredential{}, core.ErrNotFound
	}
	if live {
		history = history[len(history)-1:]
	}
	codec, _ := canonical.NewPolicyManifestCodec()
	sig, _ := crypt.NewPolicySignatures(codec)
	for i := len(history) - 1; i >= 0; i-- {
		row := history[i]
		var payload struct {
			Manifest  []byte
			Authority core.NodeRole
		}
		if json.Unmarshal(row.Body.Payload, &payload) != nil || payload.Authority != core.RoleLocal {
			return identity.AgentCredential{}, core.ErrStorageFailure
		}
		signed, e := codec.DecodeSignedManifest(payload.Manifest)
		if e != nil {
			return identity.AgentCredential{}, e
		}
		f := signed.Manifest.Fields()
		a := f.Agent
		if a.AgentID != ref.AgentID || a.CredentialVersion != ref.CredentialVersion {
			continue
		}
		owner, e := getOwner(ctx, tx, identity.OwnerCredentialRef{InstanceID: ref.Wallet.InstanceID, CredentialVersion: f.OwnerCredentialVersion})
		if e != nil || owner.Key.KeyID != f.OwnerKeyID || f.Scope.Environment != host.Environment || f.Scope.Wallet.WalletID != ref.Wallet.WalletID || row.Body.State != "ACTIVE" || sig.VerifyPolicyManifest(ctx, owner.Key.PublicKey, signed) != nil {
			return identity.AgentCredential{}, core.ErrAuthorizationDenied
		}
		at := time.UnixMilli(int64(row.Body.UpdatedAt)).UTC()
		return identity.AgentCredential{Ref: ref, BindingVersion: a.BindingVersion, Key: a.Key, Status: a.Status, Scopes: a.Scopes, RecordVersion: core.RecordVersion{Version: f.PolicyVersion, CreatedAt: at, UpdatedAt: at}}, nil
	}
	return identity.AgentCredential{}, core.ErrAuthorizationDenied
}

// CompleteMPC publishes a variant whose local signing checkpoint has already
// committed. Authorization and exposure come from B on the signing socket.
func (r *replacementRepository) CompleteMPC(c context.Context, ref job.JobRef, at time.Time) (out variant.Record, err error) {
	err = r.scope.use(c, func(ctx context.Context, tx *sql.Tx) error {
		v, e := readReplacement(ctx, tx, ref)
		if e != nil {
			return e
		}
		cp, e := readCommitment(ctx, tx, ref.Wallet, ref.RequestID)
		if e != nil {
			return e
		}
		if cp.PlanHash != v.PlanHash || v.Plan.Header().Binding.BackendID != wallet.MPCBackendID || v.Request.Proof.Agent == nil || v.Confirmation == nil {
			return core.ErrScopeMismatch
		}
		if v.State == variant.Exposed {
			out = v
			return nil
		}
		if v.State != variant.Confirmed {
			return core.ErrInvalidTransition
		}
		for _, st := range []variant.State{variant.Authorized, variant.Exposed} {
			next := v
			next.State = st
			next.Version++
			next.UpdatedAt = at
			if e = updateReplacement(ctx, tx, v, next); e != nil {
				return e
			}
			v = next
		}
		out = v
		return nil
	})
	return
}

// Resolve the original signer's historical binding even after a rotation.
func (r *replacementRepository) SourceAgent(ctx context.Context, record variant.Record) (*job.AgentBinding, error) {
	var binding *job.AgentBinding
	err := r.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		var e error
		binding, e = variantAgentBinding(c, tx, record)
		return e
	})
	return binding, err
}

func variantAgentBinding(ctx context.Context, tx *sql.Tx, record variant.Record) (*job.AgentBinding, error) {
	proof := record.Request.Proof.Agent
	if proof == nil {
		return nil, nil
	}
	ref := identity.AgentCredentialRef{Wallet: record.Ref.Wallet, AgentID: proof.Message.AgentID, CredentialVersion: identity.CredentialVersion(proof.Message.Header.CredentialVersion)}
	a, e := replacementAgent(ctx, tx, ref, false)
	if e != nil {
		return nil, e
	}
	if a.Key.KeyID != proof.Message.Header.KeyID {
		return nil, core.ErrScopeMismatch
	}
	return &job.AgentBinding{Credential: ref, KeyID: a.Key.KeyID, BindingVersion: a.BindingVersion}, nil
}
