package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Validate the existing signed local copy, including copies installed before
// address allocation existed. This path makes no peer call.
func (s *Sessions) walletPolicy(c context.Context, tx storage.TxPorts, ref core.WalletRef) (policy.ManifestFields, time.Time, error) {
	v, at, err := s.policyForSource(c, tx, ref, nil)
	return v.fields, at, err
}

// Valid only inside the transaction that verified both signed records.
// Their validity windows can still expire while reading a replacement.
type verifiedWalletPolicy struct {
	fields                    policy.ManifestFields
	bindingFrom, bindingUntil identity.MessageTime
}

func (v verifiedWalletPolicy) currentAt(now identity.MessageTime) bool {
	return v.bindingFrom <= now && now < v.bindingUntil && v.fields.NotBefore <= now &&
		now < v.fields.ExpiresAt && v.fields.Agent.Status == identity.CredentialActive
}

// active, when supplied, is the record returned by ActiveSource for this
// wallet in this same transaction. Revocations and policy proofs stay live.
func (s *Sessions) policyForSource(c context.Context, tx storage.TxPorts, ref core.WalletRef, active *m.Record) (verifiedWalletPolicy, time.Time, error) {
	var zero verifiedWalletPolicy
	if ref.InstanceID != s.d.Instance {
		return zero, time.Time{}, core.ErrScopeMismatch
	}
	var floor core.StateVersion
	if x, e := tx.DeviceRecovery().Replacement(c, ref); e == nil {
		record, e := tx.Peering().Get(c, s.d.Instance, peering.RecoveryCompleted, string(x.Intent.Freeze.ID))
		if e != nil {
			return zero, time.Time{}, core.ErrAuthorizationDenied
		}
		var ev completionEvidence
		if json.Unmarshal(record.Body.Payload, &ev) != nil || ev.Recovery != x.Intent.Freeze.ID {
			return zero, time.Time{}, core.ErrStorageFailure
		}
		floor = ev.Version
	} else if !errors.Is(e, core.ErrNotFound) {
		return zero, time.Time{}, e
	} else if _, e := tx.DeviceRecovery().Get(c, ref); e == nil {
		return zero, time.Time{}, core.ErrAuthorizationDenied
	} else if !errors.Is(e, core.ErrNotFound) {
		return zero, time.Time{}, e
	}
	rec, e := tx.Peering().Get(c, s.d.Instance, peering.PolicyRecord, string(ref.WalletID))
	if e != nil {
		return zero, time.Time{}, e
	}
	var st policyState
	if rec.Body.State != "ACTIVE" || json.Unmarshal(rec.Body.Payload, &st) != nil || st.Authority != s.d.Role {
		return zero, time.Time{}, core.ErrAuthorizationDenied
	}
	signed, e := s.d.Policies.DecodeSignedManifest(st.Manifest)
	if e != nil {
		return zero, time.Time{}, e
	}
	f := signed.Manifest.Fields()
	if active == nil {
		record, _, err := s.currentSource(c, tx, ref)
		if err != nil {
			return zero, time.Time{}, err
		}
		active = &record
	}
	_, binding, e := s.activeWallet(c, tx, rec.Body.PairingID, ref.WalletID)
	if e != nil {
		return zero, time.Time{}, e
	}
	origin := binding.AuthorityInstance
	if origin == "" {
		origin = binding.Binding.Devices.Local.Instance
	}
	if f.Scope.Wallet.InstanceID != origin || f.Scope.Wallet.WalletID != ref.WalletID || f.Scope.Environment != s.d.Environment || f.Scope.KeyRef != active.Descriptor.Scope.KeyRef || (st.BindingHash != active.Descriptor.Scope.WalletBindingHash && (binding.Renewal == nil || binding.Renewal.PolicyBinding != st.BindingHash)) || f.PolicyVersion < floor || f.PolicyVersion != rec.Body.Version {
		return zero, time.Time{}, core.ErrScopeMismatch
	}
	if e = s.CheckMPCBinding(c, tx, rec.Body.PairingID, active.Descriptor); e != nil {
		return zero, time.Time{}, e
	}
	owner, e := tx.Identity().GetActiveOwner(c, ref.InstanceID)
	if e != nil {
		return zero, time.Time{}, e
	}
	if owner.Ref.CredentialVersion != f.OwnerCredentialVersion || owner.Key.KeyID != f.OwnerKeyID || owner.Status != identity.CredentialActive {
		return zero, time.Time{}, core.ErrAuthorizationDenied
	}
	if e = s.d.PolicySignatures.VerifyPolicyManifest(c, owner.Key.PublicKey, signed); e != nil {
		return zero, time.Time{}, e
	}
	v := verifiedWalletPolicy{fields: f, bindingFrom: binding.Binding.IssuedAt, bindingUntil: binding.Binding.ExpiresAt}
	if !v.currentAt(identity.MessageTime(s.d.Now().UnixMilli())) {
		return zero, time.Time{}, core.ErrAuthorizationDenied
	}
	return v, time.UnixMilli(int64(rec.Body.UpdatedAt)).UTC(), nil
}
func (s *Sessions) addressPolicy(c context.Context, tx storage.TxPorts, ref core.WalletRef) (policy.ManifestFields, time.Time, error) {
	if s.d.Role != core.RoleLocal {
		return policy.ManifestFields{}, time.Time{}, core.ErrScopeMismatch
	}
	f, at, err := s.walletPolicy(c, tx, ref)
	if err == nil && !slices.Contains(f.Agent.Scopes, "address.derive") {
		err = core.ErrAuthorizationDenied
	}
	return f, at, err
}

// SigningPolicy checks live wallet, device, Config, lease and signed Agent policy
// in the caller's transaction. Each peer resolves the wallet in its own instance.
func (s *Sessions) SigningPolicy(c context.Context, tx storage.TxPorts, ref core.WalletRef, config identity.MessageDigest) (policy.ManifestFields, error) {
	v, err := s.signingPolicyForSource(c, tx, ref, config, nil)
	return v.fields, err
}
func (s *Sessions) signingPolicyForSource(c context.Context, tx storage.TxPorts, ref core.WalletRef, config identity.MessageDigest, active *m.Record) (verifiedWalletPolicy, error) {
	if s.d.CheckConfigLease == nil || config == (identity.MessageDigest{}) {
		return verifiedWalletPolicy{}, core.ErrAuthorizationUnavailable
	}
	if err := s.d.CheckConfigLease(tx, ref, config); err != nil {
		return verifiedWalletPolicy{}, err
	}
	v, _, err := s.policyForSource(c, tx, ref, active)
	if err == nil && (!slices.Contains(v.fields.Agent.Scopes, "transaction.prepare") || !slices.Contains(v.fields.Agent.Scopes, "transaction.confirm")) {
		err = core.ErrAuthorizationDenied
	}
	return v, err
}

func (s *Sessions) MPCAddressAgent(c context.Context, tx storage.TxPorts, ref identity.AgentCredentialRef) (identity.AgentCredential, error) {
	f, at, e := s.addressPolicy(c, tx, ref.Wallet)
	if e != nil {
		return identity.AgentCredential{}, e
	}
	return manifestAgent(f, at, ref)
}

func (s *Sessions) MPCTransactionAgent(c context.Context, tx storage.TxPorts, ref identity.AgentCredentialRef) (identity.AgentCredential, error) {
	f, at, err := s.walletPolicy(c, tx, ref.Wallet)
	if err != nil {
		return identity.AgentCredential{}, err
	}
	return manifestAgent(f, at, ref)
}

func manifestAgent(f policy.ManifestFields, at time.Time, ref identity.AgentCredentialRef) (identity.AgentCredential, error) {
	a := f.Agent
	if a.AgentID != ref.AgentID || a.CredentialVersion != ref.CredentialVersion {
		return identity.AgentCredential{}, core.ErrAuthenticationFailed
	}
	return identity.AgentCredential{Ref: ref, BindingVersion: a.BindingVersion, Key: a.Key, Scopes: slices.Clone(a.Scopes), Status: a.Status, RecordVersion: core.RecordVersion{Version: f.PolicyVersion, CreatedAt: at, UpdatedAt: at}}, nil
}
func (s *Sessions) CheckAddressSelection(c context.Context, tx storage.TxPorts, ref core.WalletRef, selection chain.Selection) error {
	f, _, e := s.addressPolicy(c, tx, ref)
	if e != nil {
		return e
	}
	for _, rule := range f.Rules.EVM {
		if rule.Selection == selection {
			return nil
		}
	}
	return core.ErrAuthorizationDenied
}

type observedHead struct {
	key     identity.SigningKeyID
	blocker string
	version core.StateVersion
	hash    string
	at      time.Time
}

// Only a bounded background policy pull establishes freshness. Restarting A
// drops observations. A pending higher reservation immediately fences old views.
func (s *Sessions) DiscoveryPolicy(c context.Context, tx storage.TxPorts, ref core.WalletRef, key identity.SigningKeyID) (policy.ManifestFields, error) {
	var empty policy.ManifestFields
	s.observationMu.RLock()
	obs := s.discoveryHeads[ref.WalletID]
	lastLeaseAt := s.leaseTimes[ref]
	s.observationMu.RUnlock()
	pending := func(reason string) error {
		e := &core.PolicySyncPending{Reason: reason}
		if obs.version != 0 && obs.key == key {
			e.LastPeerLeaseAt = lastLeaseAt
			e.LastVersion, e.LastVerifiedAt = obs.version, obs.at.UnixMilli()
		}
		return e
	}
	if obs.blocker != "" {
		return empty, pending(obs.blocker)
	}
	if obs.version == 0 {
		return empty, pending("HEAD_NOT_OBSERVED")
	}
	age := s.d.Now().Sub(obs.at)
	if age < 0 || age > 30*time.Second {
		return empty, pending("HEAD_OBSERVATION_EXPIRED")
	}
	v, e := tx.Identity().ReservedPolicyVersion(c, ref)
	if e != nil {
		return empty, e
	}
	if v > obs.version {
		return empty, pending("NEWER_POLICY_RESERVED")
	}
	fields, _, e := s.walletPolicy(c, tx, ref)
	if e != nil {
		return empty, e
	}
	m, e := policy.NewManifest(fields)
	if e != nil {
		return empty, e
	}
	hash, e := s.d.Policies.HashManifest(m)
	if e != nil {
		return empty, e
	}
	if fields.PolicyVersion != obs.version || hex.EncodeToString(hash[:]) != obs.hash {
		return empty, pending("LOCAL_HEAD_MISMATCH")
	}
	return fields, nil
}
