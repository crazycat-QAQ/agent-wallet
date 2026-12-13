package peering

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

const TaskRetryBodyType identity.BodyType = "wallet.task.retry.v1"

// The retry envelope addresses the coordinator, with both exact audiences
// committed by the previous descriptor and the immutable task. One signed
// command is independently verified on both nodes.
func CheckTaskRetryEnvelope(cmd Command, proof identity.SignedOwnerCommand, hash identity.MessageDigest, intent KeygenRetryIntent) error {
	m := proof.Message
	if cmd.Validate() != nil || cmd.Action != KeygenReauthorize || proof.Validate() != nil || m.Header.BodyType != TaskRetryBodyType || m.Header.BodyHash != hash || m.Header.Environment != cmd.Environment ||
		m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: cmd.Instance}) || m.Request.RequestID != intent.NextID || string(cmd.OperationID) != intent.NextID ||
		m.CommandSequence != 1 || m.MessageID != intent.NextID || m.Request.IdempotencyKey != intent.NextID || m.IssuedAt != intent.ValidFrom || m.Expiry != intent.ValidUntil {
		return core.ErrAuthenticationFailed
	}
	return nil
}

// Signed as the payload of keygen.reauthorize. The old descriptor commits
// wallet, KeyRef, both devices, binding revision, protocol and original grant.
type KeygenRetryIntent struct {
	PreviousID, NextID    string
	PreviousDescriptor    identity.MessageDigest
	ValidFrom, ValidUntil identity.MessageTime
	CreationID            string
}

// Nodes permanently retire S1 and agree on the one successor ID. The Owner
// can come online later and set a fresh execution window for that nomination.
type KeygenNomination struct {
	PreviousID, NextID string
	PreviousDescriptor identity.MessageDigest
	CreationID         string
}

func (d KeygenRetryIntent) Nomination() KeygenNomination {
	return KeygenNomination{PreviousID: d.PreviousID, NextID: d.NextID, PreviousDescriptor: d.PreviousDescriptor, CreationID: d.CreationID}
}
func (n KeygenNomination) Encode() ([]byte, error) {
	if !validPairID(n.PreviousID) || !validPairID(n.NextID) || n.PreviousID == n.NextID || n.PreviousDescriptor == (identity.MessageDigest{}) || !core.ValidToken(n.CreationID, core.MaxIdentifierBytes) {
		return nil, core.ErrInvalidArgument
	}
	old, _ := hex.DecodeString(n.PreviousID)
	next, _ := hex.DecodeString(n.NextID)
	raw := append(old, next...)
	raw = append(raw, n.PreviousDescriptor[:]...)
	return append(raw, n.CreationID...), nil
}
func DecodeKeygenNomination(raw []byte) (KeygenNomination, error) {
	if len(raw) <= 96 || len(raw) > 96+core.MaxIdentifierBytes {
		return KeygenNomination{}, core.ErrInvalidArgument
	}
	n := KeygenNomination{PreviousID: hex.EncodeToString(raw[:32]), NextID: hex.EncodeToString(raw[32:64]), PreviousDescriptor: identity.MessageDigest(raw[64:96]), CreationID: string(raw[96:])}
	if _, e := n.Encode(); e != nil {
		return KeygenNomination{}, e
	}
	return n, nil
}
func (n KeygenNomination) Hash() (identity.MessageDigest, error) {
	raw, e := n.Encode()
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return sha256.Sum256(append([]byte("agent-wallet/keygen-retirement/v1\x00"), raw...)), nil
}

func (d KeygenRetryIntent) Encode() ([]byte, error) {
	nomination, e := d.Nomination().Encode()
	if e != nil || d.ValidFrom == 0 || d.ValidUntil <= d.ValidFrom || d.ValidUntil > identity.MaxMessageTime {
		return nil, core.ErrInvalidArgument
	}
	raw := append([]byte(nil), nomination[:96]...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(d.ValidFrom))
	raw = binary.BigEndian.AppendUint64(raw, uint64(d.ValidUntil))
	return append(raw, d.CreationID...), nil
}

func DecodeKeygenRetryIntent(raw []byte) (KeygenRetryIntent, error) {
	if len(raw) <= 112 || len(raw) > 112+core.MaxIdentifierBytes {
		return KeygenRetryIntent{}, core.ErrInvalidArgument
	}
	d := KeygenRetryIntent{PreviousID: hex.EncodeToString(raw[:32]), NextID: hex.EncodeToString(raw[32:64]), PreviousDescriptor: identity.MessageDigest(raw[64:96]), ValidFrom: identity.MessageTime(binary.BigEndian.Uint64(raw[96:104])), ValidUntil: identity.MessageTime(binary.BigEndian.Uint64(raw[104:112])), CreationID: string(raw[112:])}
	if _, e := d.Encode(); e != nil {
		return KeygenRetryIntent{}, e
	}
	return d, nil
}

// Both instances sign the same intent inside their own targeted Owner commands.
func (d KeygenRetryIntent) Hash() (identity.MessageDigest, error) {
	raw, e := d.Encode()
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return sha256.Sum256(append([]byte("agent-wallet/keygen-reauthorize/v1\x00"), raw...)), nil
}
