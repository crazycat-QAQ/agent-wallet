package protocol

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
)

// Typed public codecs only. Encoding does not authenticate or activate trust.
type PairingCodec interface {
	EncodeOwnerTask(pairing.OwnerTask) ([]byte, error)
	DecodeOwnerTask([]byte) (pairing.OwnerTask, error)
	HashOwnerTask(pairing.OwnerTask) (identity.MessageDigest, error)
	EncodePairingAuthorization(pairing.Authorization) ([]byte, error)
	DecodePairingAuthorization([]byte) (pairing.Authorization, error)
	HashPairingAuthorization(pairing.Authorization) (identity.MessageDigest, error)
	EncodePairingSession(pairing.Session) ([]byte, error)
	DecodePairingSession([]byte) (pairing.Session, error)
	HashPairingSession(pairing.Session) (identity.MessageDigest, error)
	EncodeInstanceBinding(pairing.InstancePeerBinding) ([]byte, error)
	DecodeInstanceBinding([]byte) (pairing.InstancePeerBinding, error)
	HashInstanceBinding(pairing.InstancePeerBinding) (identity.MessageDigest, error)
	EncodeWalletBinding(pairing.WalletPeerBinding) ([]byte, error)
	DecodeWalletBinding([]byte) (pairing.WalletPeerBinding, error)
	HashWalletBinding(pairing.WalletPeerBinding) (identity.MessageDigest, error)
}
