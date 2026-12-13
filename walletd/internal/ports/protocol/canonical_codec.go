package protocol

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// CanonicalCodec is the fixed v1 message codec. Unsigned Encode/Hash methods
// operate on Message only; Signature is never part of its own signing preimage.
// Hash = SHA-256(ASCII(fixed domain) || canonical Message), without a separator.
// Each method fixes its domain and rejects a mismatched Header.Domain.
//
// Signed methods serialize/parse the complete envelope, including its supplied
// signature. They check structure, NOT authenticity, body-hash correctness,
// expiry against a clock, replay, or permissions. Decode rejects noncanonical
// input rather than normalizing it. Every error returns nil/zero output.
// Returned byte slices are caller-owned. Implementations are concurrency-safe.
// There is deliberately no Encode(any), arbitrary-domain Hash, or raw-byte Hash.
type CanonicalCodec interface {
	EncodeAgentRequest(identitymodel.AgentRequest) ([]byte, error)
	HashAgentRequest(identitymodel.AgentRequest) (identitymodel.MessageDigest, error)
	EncodeOwnerCommand(identitymodel.OwnerCommand) ([]byte, error)
	HashOwnerCommand(identitymodel.OwnerCommand) (identitymodel.MessageDigest, error)
	EncodeRecoveryCommand(identitymodel.RecoveryCommand) ([]byte, error)
	HashRecoveryCommand(identitymodel.RecoveryCommand) (identitymodel.MessageDigest, error)
	EncodePeerEnvelope(identitymodel.PeerEnvelope) ([]byte, error)
	HashPeerEnvelope(identitymodel.PeerEnvelope) (identitymodel.MessageDigest, error)

	EncodeSignedAgentRequest(identitymodel.SignedAgentRequest) ([]byte, error)
	DecodeSignedAgentRequest([]byte) (identitymodel.SignedAgentRequest, error)
	EncodeSignedOwnerCommand(identitymodel.SignedOwnerCommand) ([]byte, error)
	DecodeSignedOwnerCommand([]byte) (identitymodel.SignedOwnerCommand, error)
	EncodeSignedRecoveryCommand(identitymodel.SignedRecoveryCommand) ([]byte, error)
	DecodeSignedRecoveryCommand([]byte) (identitymodel.SignedRecoveryCommand, error)
	EncodeSignedPeerEnvelope(identitymodel.SignedPeerEnvelope) ([]byte, error)
	DecodeSignedPeerEnvelope([]byte) (identitymodel.SignedPeerEnvelope, error)
}
