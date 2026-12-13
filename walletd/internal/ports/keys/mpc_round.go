package keys

import (
	"context"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// Sign only a bound round envelope using the live server-owned instance lease.
type MPCRoundSigner interface {
	SignRound(context.Context, secret.InstanceUnlockLease, m.Header, []byte) (m.Envelope, error)
}
