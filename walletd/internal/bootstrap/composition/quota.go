package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Private fixed construction. No CLI/HTTP capability, transaction signer or
// dispatcher is enabled by making this internal ledger available.
func newQuotaService(store storage.UnitOfWork, r *keyruntime.KeyRuntime, networks evm.Networks) (*quota.Service, error) {
	p, e := newEVMPolicyEngine(store)
	if e != nil {
		return nil, e
	}
	a, ar, e := newAuditServices(r)
	if e != nil {
		return nil, e
	}
	j, jr, e := newCriticalJournal(r)
	if e != nil {
		return nil, e
	}
	c, e := canonical.NewAuthorizationCodec()
	if e != nil {
		return nil, e
	}
	sig, e := crypt.NewAuthorizationSignatures(c)
	if e != nil {
		return nil, e
	}
	qr, e := keyruntime.NewQuotaRuntime(r, sig)
	if e != nil {
		return nil, e
	}
	identity, e := canonical.New()
	if e != nil {
		return nil, e
	}
	xc, e := canonical.NewExposureCodec()
	if e != nil {
		return nil, e
	}
	xsign, e := crypt.NewExposureSignatures(xc)
	if e != nil {
		return nil, e
	}
	xr, e := keyruntime.NewExposureRuntime(r, xsign)
	if e != nil {
		return nil, e
	}
	sc, e := canonical.NewSettlementCodec()
	if e != nil {
		return nil, e
	}
	return quota.New(quota.Dependencies{Networks: networks, ExposureRuntime: xr, Exposures: xc, Settlements: sc, Unsigned: chainadapter.EIP1559UnsignedCodec{}, Store: store, Policy: p, Runtime: qr, Codec: c, IdentityCodec: identity, Audit: a, AuditRuntime: ar, Journal: j, JournalRuntime: jr, Destinations: []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, Lifetime: 5 * time.Minute, Now: func() time.Time { return time.Now().UTC() }})
}
