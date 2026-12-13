package pairing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// signDescriptor copies the active wallet descriptor and binds one verified
// policy receipt. The session id is the domain-separated receipt digest.
func signDescriptor(active m.Descriptor, receipt p.SignedRecord) (m.Descriptor, error) {
	var grant SignAuthorization
	dec := json.NewDecoder(bytes.NewReader(receipt.Body.Payload))
	dec.DisallowUnknownFields()
	if active.Validate() != nil || receipt.Body.Validate() != nil || dec.Decode(&grant) != nil || dec.Decode(new(any)) != io.EOF {
		return m.Descriptor{}, core.ErrInvalidMessageEncoding
	}
	entry := grant.Entry
	if entry.Validate() != nil || entry.State != quota.Reserved || entry.Source != "" && entry.Source != quota.SourceRecoveryCancel || entry.Plan.SchemaVersion != evm.PlanVersion {
		return m.Descriptor{}, core.ErrScopeMismatch
	}
	if _, err := evm.NewNonce(entry.Slot.Nonce); err != nil {
		return m.Descriptor{}, err
	}
	walletRef := entry.Ref.Wallet
	if walletRef.WalletID != active.Scope.WalletID || walletRef.InstanceID != active.Policy.Device.Instance || entry.Ref.Environment != active.Scope.Environment || entry.Plan.Binding.KeyRef != active.Scope.KeyRef || entry.Plan.Binding.BackendID != wallet.MPCBackendID {
		return m.Descriptor{}, core.ErrScopeMismatch
	}
	if grant.Binding == 0 || grant.Binding != active.Scope.WalletBindingVersion || grant.Config == (identity.MessageDigest{}) {
		return m.Descriptor{}, core.ErrScopeMismatch
	}
	if entry.ID != entry.Ref.RequestID || receipt.Body.Kind != p.SpendAuthorization || receipt.Body.State != "RESERVED" || receipt.Body.ID != entry.ID || receipt.Body.Instance != walletRef.InstanceID || receipt.Body.Environment != entry.Ref.Environment {
		return m.Descriptor{}, core.ErrScopeMismatch
	}
	if entry.Plan.Hash == ([32]byte{}) || entry.ProofHash == [32]byte{} || grant.IntentProofHash == [32]byte{} || entry.Source != quota.SourceRecoveryCancel && grant.Agent.Validate() != nil {
		return m.Descriptor{}, core.ErrScopeMismatch
	}
	digest := receipt.Proof.Message.Header.BodyHash
	if digest == (identity.MessageDigest{}) {
		return m.Descriptor{}, core.ErrInvalidArgument
	}
	out := active
	out.Scope.SessionID = signSessionID(digest)
	out.Scope.Operation = m.OperationContext{
		Kind:                     m.Sign,
		RequestID:                entry.Ref.RequestID,
		PlanHash:                 identity.MessageDigest(entry.Plan.Hash),
		ActiveConfigID:           hex.EncodeToString(grant.Config[:]),
		AuthorizationKind:        signing.AuthorizationAgent,
		RequestProofHash:         identity.MessageDigest(entry.ProofHash),
		AuthorizationReceiptHash: digest,
	}
	if entry.Source == quota.SourceRecoveryCancel {
		out.Scope.Operation.AuthorizationKind = signing.AuthorizationOwnerRecovery
	}
	out.CreatedAt = identity.MessageTime(entry.CreatedAt.UnixMilli())
	out.ExpiresAt = identity.MessageTime(entry.ValidUntil.UnixMilli())
	if err := out.Validate(); err != nil {
		return m.Descriptor{}, err
	}
	if !m.ValidSessionID(out.Scope.SessionID) {
		return m.Descriptor{}, core.ErrInvalidArgument
	}
	return out, nil
}

func signSessionID(receipt identity.MessageDigest) string {
	return signing.MPCSessionForReceipt(receipt)
}
