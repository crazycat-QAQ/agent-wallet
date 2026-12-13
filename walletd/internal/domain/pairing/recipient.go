package pairing

import (
	"crypto/sha256"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// OwnerRecipientID independently identifies the dedicated X25519 encryption
// key. Instance, role and version are bound separately by every sealed input.
func OwnerRecipientID(pub [32]byte) identity.MessageDigest {
	return sha256.Sum256(append([]byte("agent-wallet/owner-recipient/x25519/v1\x00"), pub[:]...))
}
