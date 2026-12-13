package composition

import (
	"context"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func newAuditServices(r *keyruntime.KeyRuntime) (*audit.Service, audit.Runtime, error) {
	c, e := canonical.NewAuditCodec()
	if e != nil {
		return nil, nil, e
	}
	sig, e := crypt.NewAuditSignatures(c)
	if e != nil {
		return nil, nil, e
	}
	runtime, e := keyruntime.NewAuditRuntime(r, sig)
	if e != nil {
		return nil, nil, e
	}
	service, e := audit.New(c, func() time.Time { return time.Now().UTC() })
	return service, runtime, e
}

type spendAuditSession struct {
	service *audit.Service
	audit.Session
}

func (s spendAuditSession) Append(ctx context.Context, tx storage.TxPorts, r model.Request) error {
	_, err := s.service.Append(ctx, tx, s.Session, r)
	return err
}
