package quota

import (
	"crypto/sha256"
	"encoding/hex"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

// Fixed kinds are selected by trusted use cases. Request IDs may already be at
// their maximum size, so never build an unbounded concatenated identifier.
func EventID(ref job.JobRef, kind string) string {
	h := sha256.Sum256([]byte(ref.Environment + "\x00" + string(ref.Wallet.InstanceID) + "\x00" + string(ref.Wallet.WalletID) + "\x00" + ref.RequestID))
	return "quota-" + kind + "-" + hex.EncodeToString(h[:])
}
