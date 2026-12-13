package peering

import (
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
)

// Only fixed public facts cross the repository boundary. The adapter recreates
// the signed canonical command from the existing immutable grant.
type RenewalRequest struct {
	TaskID             core.OperationID
	PreviousGrant      identity.MessageDigest
	PreviousID, NextID string
	IncludeOriginal    bool
	Proof              identity.SignedOwnerCommand
}

const TaskRenewBodyType identity.BodyType = "wallet.task.renew.v1"

func RenewalPayload(raw []byte) (task core.OperationID, previous identity.MessageDigest, old string, err error) {
	if len(raw) <= 64 || len(raw) > 64+core.MaxIdentifierBytes {
		return "", previous, "", core.ErrInvalidArgument
	}
	task = core.OperationID(string(raw[64:]))
	copy(previous[:], raw[:32])
	if !task.Valid() || previous == (identity.MessageDigest{}) {
		return "", previous, "", core.ErrInvalidArgument
	}
	if [32]byte(raw[32:64]) != [32]byte{} {
		old = hex.EncodeToString(raw[32:64])
	}
	return
}
func (q OwnerRequest) Renewal(t p.OwnerTask, bodyHash, signingHash identity.MessageDigest) (p.TaskRenewal, error) {
	var r p.TaskRenewal
	id, previous, old, e := RenewalPayload(q.Body.Payload)
	b, m := q.Body, q.Proof.Message
	if e != nil || b.Validate() != nil || q.Proof.Validate() != nil || b.Action != TaskRenew {
		return r, core.ErrInvalidArgument
	}
	if id != t.ID || b.PairingID != t.Pair.PairingID || b.Instance != t.Pair.Devices.Local.Instance ||
		b.Environment != t.Pair.Environment || b.WalletID != t.Wallet.WalletID || b.Version != t.Wallet.Version {
		return r, core.ErrScopeMismatch
	}
	next := string(b.OperationID)
	if !validPairID(next) || old == next || m.CommandSequence != 1 || m.Request.RequestID != next ||
		m.Request.IdempotencyKey != next || m.MessageID != next {
		return r, core.ErrScopeMismatch
	}
	resource := identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: b.Instance}
	if m.Header.BodyType != TaskRenewBodyType || m.Header.BodyHash != bodyHash || m.Header.Environment != b.Environment ||
		m.Header.Resource != resource || m.Expiry-m.IssuedAt > identity.MessageTime(p.MaxPairingLifetimeMillis) ||
		m.Expiry > t.Wallet.ExpiresAt {
		return r, core.ErrScopeMismatch
	}

	return p.TaskRenewal{PreviousGrant: previous, PreviousID: old, NextID: string(b.OperationID), SigningHash: signingHash, From: m.IssuedAt, Until: m.Expiry}, nil
}
