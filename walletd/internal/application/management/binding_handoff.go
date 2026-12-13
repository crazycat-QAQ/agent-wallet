package management

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strings"
)

func (s *Service) AgentEndpoint() (string, core.InstanceID) { return s.d.Environment, s.d.Instance }

func (s *Service) validateDraft(ctx context.Context, tx storage.TxPorts, q model.BindingApplication) (policy.Manifest, error) {
	m, e := s.d.Policies.DecodeManifest(q.Manifest)
	if e != nil {
		return m, e
	}
	f := m.Fields()
	hash, e := s.d.Policies.HashManifest(m)
	if e != nil {
		return m, e
	}
	ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: q.Wallet}
	w, e := tx.Wallets().Get(ctx, ref)
	if e != nil {
		return m, e
	}
	owner, e := tx.Identity().GetActiveOwner(ctx, s.d.Instance)
	if e != nil {
		return m, e
	}
	source := s.d.Instance
	if r := q.Recovery; *r != (model.BindingRecovery{}) {
		replacement, e := tx.DeviceRecovery().Replacement(ctx, ref)
		if e != nil {
			return m, e
		}
		t := replacement.Intent
		if !replacement.Confirmed || r.Target != s.d.Instance || w.State != core.WalletRecoveryLocked || t.Freeze.ID != r.ID || t.Source.LocalInstance != r.Source || t.Binding.Devices.Local.Instance != r.Target || t.Freeze.Wallet != q.Wallet || t.Binding.KeyRef != r.KeyRef || r.KeyRef != f.Scope.KeyRef {
			return m, core.ErrScopeMismatch
		}
		source = r.Source
	} else if w.State == core.WalletRecoveryLocked {
		return m, core.ErrScopeMismatch
	} else if w.Mode == core.WalletMPC2of2 {
		scope, e := s.d.Pairings.DraftPolicyScope(ctx, tx, ref)
		if e != nil {
			return m, e
		}
		if f.Scope != scope {
			return m, core.ErrScopeMismatch
		}
		source = scope.Wallet.InstanceID
	}
	if f.OwnerKeyID != owner.Key.KeyID || f.OwnerCredentialVersion != owner.Ref.CredentialVersion || f.Scope.Environment != s.d.Environment || f.Scope.Wallet != (core.WalletRef{InstanceID: source, WalletID: q.Wallet}) ||
		f.Agent.Status != identity.CredentialActive || !bytes.Equal(hash[:], q.Hash) || !bytes.Equal(f.Agent.Key.PublicKey[:], q.Public) || int64(f.ExpiresAt) < q.Expires {
		return m, core.ErrScopeMismatch
	}
	if _, e = s.d.BindingSignatures.ParsePublicKey(q.Public); e != nil {
		return m, e
	}
	return m, nil
}
func (s *Service) OwnerHandoff(ctx context.Context, draft bool, raw []byte, proof identity.SignedOwnerCommand) (out model.HandoffView, err error) {
	q, e := s.d.Codec.DecodeBindingApplication(raw, draft)
	if e != nil {
		return out, e
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: s.d.Instance, WalletID: q.Wallet}
	hash := sha256.Sum256(append(append([]byte(q.Type), 0), raw...))
	h := proof.Message.Header
	if q.Environment != s.d.Environment || q.Instance != s.d.Instance || h.BodyHash != hash || h.BodyType != q.Type || h.Resource != resource || h.Environment != q.Environment || proof.Message.Request.RequestID != string(q.Operation) || proof.Message.Request.IdempotencyKey != string(q.Operation) {
		return out, core.ErrAuthenticationFailed
	}
	p, e := s.d.Auth.VerifyOwnerCommand(ctx, proof)
	if e != nil {
		return out, e
	}
	action := identity.APIAction(strings.TrimSuffix(string(q.Type), ".v1"))
	if e = s.d.Authorize.Authorize(ctx, p, action, resource); e != nil {
		return out, e
	}
	_, e = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: q.Operation, BodyType: q.Type, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		old, e := tx.Management().BindingDraft(c, q.Instance, q.Application)
		if e == nil {
			prior, e := s.d.Codec.DecodeBindingApplication(old.Body, true)
			if e != nil {
				return nil, e
			}
			if prior.Wallet != q.Wallet || draft && !bytes.Equal(raw, old.Body) {
				return nil, core.ErrIdempotencyConflict
			}
		} else {
			if !draft || !errors.Is(e, core.ErrNotFound) {
				return nil, e
			}
			m, e := s.validateDraft(c, tx, q)
			if e != nil {
				return nil, e
			}
			now := s.d.Now().UnixMilli()
			if now < int64(m.Fields().NotBefore) || q.Expires <= now || q.Expires > now+900000 {
				return nil, core.ErrAuthenticationExpired
			}
			e = tx.Management().InsertBindingDraft(c, core.WalletRef{InstanceID: q.Instance, WalletID: q.Wallet}, q.Application, model.BindingDraft{KeyID: m.Fields().Agent.Key.KeyID, Body: raw})
			if e != nil {
				return nil, e
			}
		}
		return []byte(q.Application), nil
	})
	if e != nil {
		return out, e
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		owner, e := tx.Identity().GetActiveOwner(c, q.Instance)
		if e != nil {
			return e
		}
		if owner.Key.KeyID != h.KeyID || core.StateVersion(owner.Ref.CredentialVersion) != h.CredentialVersion {
			return core.ErrAuthenticationFailed
		}
		d, e := tx.Management().BindingDraft(c, q.Instance, q.Application)
		if e != nil {
			return e
		}
		stored, e := s.d.Codec.DecodeBindingApplication(d.Body, true)
		if e != nil {
			return e
		}
		if stored.Wallet != q.Wallet {
			return core.ErrScopeMismatch
		}
		out, e = s.handoffView(stored, d.Proof, !draft)
		return e
	})
	return
}
func (s *Service) handoffView(q model.BindingApplication, raw []byte, full bool) (v model.HandoffView, err error) {
	v = model.HandoffView{Application: q.Application, Hash: hex.EncodeToString(q.Hash), Expires: q.Expires, State: "DRAFT"}
	if full {
		v.Manifest = q.Manifest
	}
	if len(raw) > 0 {
		proof, e := s.d.Identity.DecodeSignedAgentRequest(raw)
		if e != nil {
			return v, e
		}
		v.State = "PROVED"
		if full {
			v.Proof = raw
			v.Issued = int64(proof.Message.Replay.IssuedAt)
			v.ProofExpires = int64(proof.Message.Replay.Expiry)
		}
	}
	if s.d.Now().UnixMilli() >= q.Expires {
		v.State = "EXPIRED"
	}
	return v, nil
}

// The caller authenticates the claim against this public key before releasing the view.
func (s *Service) ClaimMaterial(ctx context.Context, id string) (pub identity.IdentityPublicKey, v model.HandoffView, err error) {
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		d, e := tx.Management().BindingDraft(c, s.d.Instance, id)
		if e != nil {
			return e
		}
		q, e := s.d.Codec.DecodeBindingApplication(d.Body, true)
		if e != nil {
			return e
		}
		m, e := s.validateDraft(c, tx, q)
		if e != nil {
			return e
		}
		if s.d.Now().UnixMilli() >= q.Expires {
			return core.ErrAuthenticationExpired
		}
		pub = m.Fields().Agent.Key.PublicKey
		v = model.HandoffView{Application: id, Hash: hex.EncodeToString(q.Hash), Expires: q.Expires, Manifest: q.Manifest}
		if *q.Recovery != (model.BindingRecovery{}) {
			v.Recovery = q.Recovery
		}
		return nil
	})
	return
}

func (s *Service) StorePossession(ctx context.Context, id, hash string, raw []byte) (out model.HandoffView, err error) {
	proof, e := s.d.Identity.DecodeSignedAgentRequest(raw)
	if e != nil {
		return out, core.ErrAuthenticationFailed
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		d, e := tx.Management().BindingDraft(c, s.d.Instance, id)
		if e != nil {
			return e
		}
		q, e := s.d.Codec.DecodeBindingApplication(d.Body, true)
		if e != nil {
			return e
		}
		m, e := s.validateDraft(c, tx, q)
		if e != nil {
			return e
		}
		now := s.d.Now().UnixMilli()
		replay := proof.Message.Replay
		if now >= q.Expires || hash != hex.EncodeToString(q.Hash) {
			return core.ErrAuthenticationFailed
		}
		expected, e := policy.AgentBindingProofMessage(m, policy.ManifestHash(q.Hash), replay.IssuedAt, replay.Expiry)
		if e != nil || expected != proof.Message || int64(replay.IssuedAt) > now || int64(replay.Expiry) > q.Expires {
			return core.ErrAuthenticationFailed
		}
		if e = s.d.BindingSignatures.VerifyAgentRequest(c, m.Fields().Agent.Key.PublicKey, proof); e != nil {
			return e
		}
		if !bytes.Equal(raw, d.Proof) {
			if now >= int64(replay.Expiry) {
				return core.ErrAuthenticationExpired
			}
			if len(d.Proof) > 0 {
				previous, e := s.d.Identity.DecodeSignedAgentRequest(d.Proof)
				if e != nil {
					return e
				}
				if now < int64(previous.Message.Replay.Expiry) || replay.IssuedAt <= previous.Message.Replay.IssuedAt {
					return core.ErrVersionConflict
				}
				// A current Local HD head is authoritative. An unsynchronised MPC head alone cannot prove absence.
				ref := core.WalletRef{InstanceID: q.Instance, WalletID: q.Wallet}
				w, e := tx.Wallets().Get(c, ref)
				if e != nil {
					return e
				}
				if w.Mode == core.WalletMPC2of2 && *q.Recovery == (model.BindingRecovery{}) {
					reserved, e := tx.Identity().ReservedPolicyVersion(c, ref)
					if e != nil {
						return e
					}
					if reserved >= m.Fields().PolicyVersion {
						return core.ErrPolicyActivationUncertain
					}
					record, e := tx.Peering().Get(c, q.Instance, peering.PolicyRecord, string(q.Wallet))
					if e != nil && !errors.Is(e, core.ErrNotFound) {
						return e
					}
					if e == nil && record.Body.Version >= m.Fields().PolicyVersion {
						return core.ErrVersionConflict
					}
				}
				head, e := tx.Policies().GetCurrent(c, ref)
				if e != nil && !errors.Is(e, core.ErrNotFound) {
					return e
				}
				if e == nil && head.Signed.Manifest.Fields().PolicyVersion >= m.Fields().PolicyVersion {
					return core.ErrVersionConflict
				}
			}
			if *q.Recovery != (model.BindingRecovery{}) {
				if e = tx.Identity().ClaimAgentWallet(c, core.WalletRef{InstanceID: q.Instance, WalletID: q.Wallet}, m.Fields().Agent.Key); e != nil {
					return e
				}
			}
			if e = tx.Management().SetBindingProof(c, q.Instance, id, proof); e != nil {
				return e
			}
		}
		out = model.HandoffView{Application: id, Hash: hash, State: "PROVED", Issued: int64(replay.IssuedAt), ProofExpires: int64(replay.Expiry)}
		return nil
	})
	return
}

func (s *Service) InstallationLookup(ctx context.Context, original []byte, query identity.SignedOwnerCommand) (model.InstallationResult, error) {
	return s.d.Pairings.InstallationLookup(ctx, original, query)
}
