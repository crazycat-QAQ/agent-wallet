package mpcsession

import (
	"context"
	"encoding/hex"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// The local coordinator allocates the ID before staging either peer. Keep
// that ID for lookup if a commit or a response has an unknown outcome.
func NewSessionID(entropy crypto.EntropySource) (string, error) {
	var nonce [32]byte
	if entropy == nil {
		return "", core.ErrInvalidArgument
	}
	n, e := entropy.Read(nonce[:])
	if e != nil || n != len(nonce) || nonce == [32]byte{} {
		return "", core.ErrEntropyFailure
	}
	return hex.EncodeToString(nonce[:]), nil
}

// Stage the same immutable descriptor independently on each bound node.
// Initial authorization is examined in the transaction taking the key slot.
func (g *Gate) Stage(ctx context.Context, pid string, d m.Descriptor, until identity.MessageTime) (out m.Record, err error) {
	if g == nil || ctx == nil || !m.ValidSessionID(pid) || d.Validate() != nil || until > d.ExpiresAt {
		return out, core.ErrInvalidArgument
	}
	err = g.localTx(ctx, func(tx storage.TxPorts) error {
		call := tx.Context()
		if e := g.trust.CheckMPCBinding(call, tx, pid, d); e != nil {
			return e
		}
		if e := g.auth.AuthorizeMPC(call, tx, d); e != nil {
			return e
		}
		now := identity.MessageTime(g.now().UnixMilli())
		if now >= until || d.ValidateAt(now) != nil {
			return core.ErrAuthenticationExpired
		}
		row, e := tx.MPCSessions().Create(call, d, until)
		out = row.Record
		return e
	})
	if err != nil {
		return m.Record{}, err
	}
	return out, nil
}
