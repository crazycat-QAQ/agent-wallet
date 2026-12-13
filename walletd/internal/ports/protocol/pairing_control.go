package protocol

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
)

type PairingControlCodec interface {
	EncodePairingDraft(pairing.DraftBody) ([]byte, error)
	DecodePairingDraft([]byte) (pairing.DraftBody, error)
	HashPairingDraft(pairing.DraftBody) (identity.MessageDigest, error)
	EncodePairingRead(pairing.ReadBody) ([]byte, error)
	DecodePairingRead([]byte) (pairing.ReadBody, error)
	HashPairingRead(pairing.ReadBody) (identity.MessageDigest, error)
	EncodePairingCheckpoint(pairing.Checkpoint) ([]byte, error)
	DecodePairingCheckpoint([]byte) (pairing.Checkpoint, error)
	HashPairingCheckpoint(pairing.Checkpoint) (identity.MessageDigest, error)
}
