package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	reconciliation "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/reconciliation"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Reader/settings are trusted server configuration. No caller-supplied URL or
// finalized flag, no poller/worker launch, signer or broadcasting dependency.
func newEVMReconciler(store storage.UnitOfWork, r *keyruntime.KeyRuntime, reader ports.ReadOnlyRPC, settings evm.RPCSettings) (*reconciliation.Service, error) {
	verifier, e := chainadapter.NewEvidenceVerifier(reader, settings)
	if e != nil {
		return nil, e
	}
	codec, e := canonical.NewReconciliationCodec()
	if e != nil {
		return nil, e
	}
	audit, ar, e := newAuditServices(r)
	if e != nil {
		return nil, e
	}
	journal, jr, e := newCriticalJournal(r)
	if e != nil {
		return nil, e
	}
	return reconciliation.New(reconciliation.Dependencies{Store: store, Reader: reader, Verifier: verifier, Codec: codec, Audit: audit, AuditRuntime: ar, Journal: journal, JournalRuntime: jr, Destinations: []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, Now: func() time.Time { return time.Now().UTC() }})
}
