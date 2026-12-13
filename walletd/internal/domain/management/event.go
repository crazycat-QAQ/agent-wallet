package management

import (
	"crypto/sha256"
	"encoding/hex"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// EventRef binds the trusted fixed kind prefix, Wallet and instance-wide
// OperationID into a bounded Audit identifier. It never changes replay scope.
type EventRef struct {
	Prefix    string
	Operation core.OperationID
}

func Event(prefix string, id core.OperationID) EventRef { return EventRef{prefix, id} }
func (e EventRef) ID(ref core.WalletRef) string {
	hash := sha256.Sum256([]byte("agent-wallet/management-event/v1\x00" + string(ref.InstanceID) + "\x00" + string(ref.WalletID) + "\x00" + string(e.Operation)))
	// ':' cannot begin a legacy OperationID, so these cannot alias legacy IDs.
	return e.Prefix + ":" + hex.EncodeToString(hash[:])
}
func (e EventRef) IDs(ref core.WalletRef) []string {
	ids := []string{e.ID(ref)}
	legacy := e.Prefix + string(e.Operation)
	if len(legacy) <= core.MaxIdentifierBytes {
		ids = append(ids, legacy)
	}
	return ids
}
