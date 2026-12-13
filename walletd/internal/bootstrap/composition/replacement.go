package composition

import (
	"context"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	replacement "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/replacement"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Fixed internal components and configured read-only RPC, never request-selected
// signer/URL. This does not register a route or enable wallet signing/broadcast.
func newEVMReplacements(store storage.UnitOfWork, r *keyruntime.KeyRuntime, id core.InstanceID, rpc replacement.NonceRPC, peers *pairing.Sessions, networks evm.Networks) (*replacement.Service, error) {
	pc, e := canonical.New()
	if e != nil {
		return nil, e
	}
	sig, e := crypt.New(pc)
	if e != nil {
		return nil, e
	}
	opts := auth.AuthenticationOptions{InstanceID: id, NodeRole: core.RoleLocal}
	var limit func(context.Context, storage.TxPorts, model.Record) (uint64, error)
	if peers != nil {
		opts.MPCTransactionAgent = peers.MPCTransactionAgent
		limit = peers.MPCVariantLimit
	}
	a, e := auth.NewAuthenticators(store, pc, sig, opts)
	if e != nil {
		return nil, e
	}
	az, e := auth.NewAPIAuthorizer(store, opts)
	if e != nil {
		return nil, e
	}
	replay, e := auth.NewReplayGuard(store, opts)
	if e != nil {
		return nil, e
	}
	codec, e := canonical.NewReplacementCodec()
	if e != nil {
		return nil, e
	}
	plans, e := canonical.NewEVMPlanCodec()
	if e != nil {
		return nil, e
	}
	confirm, e := canonical.NewEVMConfirmationCodec()
	if e != nil {
		return nil, e
	}
	abort, e := canonical.NewEVMAbortCodec()
	if e != nil {
		return nil, e
	}
	policy, e := newEVMPolicyEngine(store)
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
	return replacement.New(replacement.Dependencies{Networks: networks, MPCVariantLimit: limit, Identity: pc, Store: store, Agents: a, Owners: a, Authorize: az, Replay: replay, Codec: codec, Plans: plans, Confirmations: confirm, Aborts: abort, Native: chainadapter.NativeTransferCodec{}, ERC20: chainadapter.ERC20TransferCodec{}, Contract: chainadapter.TrustedContractCallCodec{}, Capabilities: localhd.KeyCapabilities(), Unsigned: chainadapter.EIP1559UnsignedCodec{}, Policy: policy, RPC: rpc, Audit: audit, AuditRuntime: ar, Journal: journal, JournalRuntime: jr, Destinations: []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, Now: func() time.Time { return time.Now().UTC() }, Lifetime: 15 * time.Minute})
}
