package recovery

import (
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// Installer-retained evidence for a wallet on this instance. A newer local
// chain is acceptable only if the referenced signed record is its ancestor.
type TrustedJournalHead struct {
	Wallet   core.WalletID     `json:"wallet_id"`
	Sequence core.StateVersion `json:"sequence"`
	Hash     string            `json:"hash"`
}

func (h TrustedJournalHead) Valid() bool {
	b, e := hex.DecodeString(h.Hash)
	return h.Wallet.Valid() && h.Sequence > 0 && uint64(h.Sequence) <= core.MaxVersion && e == nil && len(b) == 32 && [32]byte(b) != ([32]byte{}) && hex.EncodeToString(b) == h.Hash
}
