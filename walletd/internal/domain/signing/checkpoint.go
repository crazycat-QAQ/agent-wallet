package signing

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// SignatureCheckpoint is the verified child signature while it is still in
// memory. Durable storage keeps only a commitment and a WDK ciphertext.
type SignatureCheckpoint struct {
	Wallet        core.WalletRef
	RequestID     string
	SessionID     string
	PlanHash      [32]byte
	SigningDigest [32]byte
	PublicKey     [33]byte
	Signature     [65]byte
}

func (c SignatureCheckpoint) Validate() error {
	if c.Wallet.Validate() != nil || !core.ValidToken(c.RequestID, core.MaxIdentifierBytes) || !core.ValidToken(c.SessionID, core.MaxIdentifierBytes) || c.PlanHash == ([32]byte{}) || c.SigningDigest == ([32]byte{}) || (c.PublicKey[0] != 2 && c.PublicKey[0] != 3) || c.Signature == ([65]byte{}) || c.Signature[64] > 1 {
		return core.ErrInvalidArgument
	}
	return nil
}

func (c SignatureCheckpoint) Hash() [32]byte {
	h := sha256.New()
	h.Write([]byte(c.Wallet.InstanceID))
	h.Write([]byte{0})
	h.Write([]byte(c.Wallet.WalletID))
	h.Write([]byte{0})
	h.Write([]byte(c.RequestID))
	h.Write([]byte{0})
	h.Write([]byte(c.SessionID))
	h.Write(c.PlanHash[:])
	h.Write(c.SigningDigest[:])
	h.Write(c.PublicKey[:])
	h.Write(c.Signature[:])
	sum := h.Sum(nil)
	return [32]byte(sum)
}

// SignatureCommitment is the public record of a sealed signature. It cannot
// rebuild a transaction.
type SignatureCommitment struct {
	Wallet        core.WalletRef
	RequestID     string
	SessionID     string
	PlanHash      [32]byte
	SignatureHash [32]byte
	LogicalKey    string
}

func (c SignatureCommitment) Validate() error {
	if c.Wallet.Validate() != nil || !core.ValidToken(c.RequestID, core.MaxIdentifierBytes) || !core.ValidToken(c.SessionID, core.MaxIdentifierBytes) || !core.ValidToken(c.LogicalKey, core.MaxIdentifierBytes) || c.PlanHash == ([32]byte{}) || c.SignatureHash == ([32]byte{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

// MPCSessionForReceipt returns the stable session ID used by both peers.
func MPCSessionForReceipt(receipt [32]byte) string {
	mac := sha256.New()
	mac.Write([]byte("agent-wallet/sign-session/v1"))
	mac.Write([]byte{0})
	mac.Write(receipt[:])
	return hex.EncodeToString(mac.Sum(nil))
}

func MPCAttemptID(request string) string {
	sum := sha256.Sum256([]byte("agent-wallet/mpc-signing-attempt/v1\x00" + request))
	return hex.EncodeToString(sum[:16])
}
