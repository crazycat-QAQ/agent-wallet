package mpcsession

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Grant payload commits the expected online generation, the mathematical source,
// and the complete wallet binding (including both devices and the KeyRef).
type RefreshIntent struct {
	Current, Source, Binding identity.MessageDigest
	Destinations             core.BackupDestinations
}

func (v RefreshIntent) Bytes() []byte {
	b := append([]byte{}, v.Current[:]...)
	b = append(b, v.Source[:]...)
	b = append(b, v.Binding[:]...)
	if v.Destinations != (core.BackupDestinations{}) {
		for _, s := range []string{v.Destinations.Local, v.Destinations.Policy} {
			if s == "" || s == "local" {
				b = append(b, make([]byte, 32)...)
			} else {
				raw, e := hex.DecodeString(s)
				if e != nil || len(raw) != 32 {
					return nil
				}
				b = append(b, raw...)
			}
		}
	}
	return b
}
func ParseRefreshIntent(b []byte) (v RefreshIntent, e error) {
	if len(b) != 96 && len(b) != 160 {
		return v, core.ErrInvalidArgument
	}
	if len(b) == 160 {
		for i, dest := range []*string{&v.Destinations.Local, &v.Destinations.Policy} {
			raw := b[96+i*32 : 128+i*32]
			if [32]byte(raw) != ([32]byte{}) {
				*dest = hex.EncodeToString(raw)
			}
		}
		if v.Destinations == (core.BackupDestinations{}) {
			v.Destinations = core.BackupDestinations{Local: "local", Policy: "local"}
		}
	}
	copy(v.Current[:], b)
	copy(v.Source[:], b[32:])
	copy(v.Binding[:], b[64:])
	if v.Current == (identity.MessageDigest{}) || v.Source == (identity.MessageDigest{}) || v.Binding == (identity.MessageDigest{}) {
		return v, core.ErrInvalidArgument
	}
	return v, nil
}

const (
	RefreshReadyA = 1 + iota
	RefreshReadyB
	RefreshCommit
	RefreshReceipt
	RefreshAck
	RefreshDone
)

type RefreshStatement struct {
	Placement                 identity.MessageDigest `json:",omitzero"`
	CheckedAt                 identity.MessageTime
	Step                      int
	Config, Package, Envelope identity.MessageDigest
	Root                      [33]byte
	Chain                     identity.MessageDigest
	Prior, Other              identity.MessageDigest
	Proof                     identity.SignedPeerEnvelope
}

// Digest identifies the signed device statement included in the next phase.
func (s RefreshStatement) Digest() identity.MessageDigest { return sha256.Sum256(s.Proof.Signature[:]) }
func (s RefreshStatement) Message(r Record) (identity.PeerEnvelope, error) {
	if s.CheckedAt < r.Descriptor.CreatedAt || s.CheckedAt > identity.MaxMessageTime || s.Step < 1 || s.Step > RefreshDone || s.Config == (identity.MessageDigest{}) || s.Package == (identity.MessageDigest{}) || s.Envelope == (identity.MessageDigest{}) || s.Chain == (identity.MessageDigest{}) || (s.Root[0] != 2 && s.Root[0] != 3) || r.Descriptor.Scope.Operation.Kind != Refresh {
		return identity.PeerEnvelope{}, core.ErrScopeMismatch
	}
	b, e := HandshakeMessage(r, s.Step%2 == 0)
	if e != nil {
		return b, e
	}
	h := sha256.New()
	h.Write([]byte("walletd/refresh-statement/v1\x00"))
	h.Write(r.DescriptorHash[:])
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(s.Step)))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(s.CheckedAt)))
	for _, f := range [][]byte{s.Config[:], s.Package[:], s.Envelope[:], s.Root[:], s.Chain[:], s.Prior[:], s.Other[:]} {
		h.Write(f)
	}
	if s.Placement != (identity.MessageDigest{}) {
		h.Write([]byte("walletd/refresh/backup-placement/v1"))
		h.Write(s.Placement[:])
	}
	copy(b.Header.BodyHash[:], h.Sum(nil))
	b.Header.BodyType = "mpc.refresh.statement.v1"
	b.Replay.Sequence = uint64(s.Step)
	b.Replay.MessageID = "refresh-" + hex.EncodeToString(b.Header.BodyHash[:])
	b.Request.IdempotencyKey = b.Replay.MessageID
	return b, b.Validate()
}
