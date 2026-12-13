package peering

import (
	"encoding/binary"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// The signed public payload fixes the active Config and the requested lifetime.
func MPCUnlockPayload(b []byte) ([32]byte, time.Duration, error) {
	if len(b) != 36 {
		return [32]byte{}, 0, core.ErrInvalidArgument
	}
	id := [32]byte(b[:32])
	ttl := time.Second * time.Duration(binary.BigEndian.Uint32(b[32:]))
	if id == ([32]byte{}) || ttl < secret.MinUnlockTTL || ttl > secret.MaxUnlockTTL {
		return [32]byte{}, 0, core.ErrInvalidArgument
	}
	return id, ttl, nil
}

// draft is HashPeerCommand with Possession empty. The Owner subsequently signs
// the hash of the final command including the ciphertext.
func MPCUnlockInputInfo(draft identity.MessageDigest, role core.NodeRole, pin pairing.RecipientRef) ([]byte, error) {
	return protectionInputInfo(draft, role, pin, "agent-wallet/mpc-wallet-unlock-input/v1")
}
func RefreshInputInfo(draft identity.MessageDigest, role core.NodeRole, pin pairing.RecipientRef) ([]byte, error) {
	return protectionInputInfo(draft, role, pin, "agent-wallet/mpc-refresh-input/v1")
}
func protectionInputInfo(draft identity.MessageDigest, role core.NodeRole, pin pairing.RecipientRef, domain string) ([]byte, error) {
	if draft == (identity.MessageDigest{}) || !role.Valid() || pin.Version == 0 || pin.KeyID == (identity.MessageDigest{}) {
		return nil, core.ErrScopeMismatch
	}
	info := []byte(domain + "\x00")
	info = binary.BigEndian.AppendUint16(info, uint16(len(role)))
	info = append(info, role...)
	info = append(info, draft[:]...)
	info = binary.BigEndian.AppendUint32(info, pin.Version)
	return append(info, pin.KeyID[:]...), nil
}
