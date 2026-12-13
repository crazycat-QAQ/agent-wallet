package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"time"
)

func newCriticalJournal(r *keyruntime.KeyRuntime) (*journal.Service, journal.Runtime, error) {
	c, e := canonical.NewCriticalCodec()
	if e != nil {
		return nil, nil, e
	}
	a, e := canonical.NewAuditCodec()
	if e != nil {
		return nil, nil, e
	}
	sig, e := crypt.NewCriticalSignatures(c)
	if e != nil {
		return nil, nil, e
	}
	runtime, e := keyruntime.NewJournalRuntime(r, sig)
	if e != nil {
		return nil, nil, e
	}
	service, e := journal.New(c, a, func() time.Time { return time.Now().UTC() })
	return service, runtime, e
}
