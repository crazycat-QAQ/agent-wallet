package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"

	"time"
)

type taskHost interface {
	app.Trust
	peering.Provider
	TaskParticipant() *pairing.TaskParticipant
}

func newWalletTaskTransport(store storage.UnitOfWork, host taskHost, cfg config.Config, algorithm mpc.Protocol) (*transport.TaskTransport, error) {
	node := host.TaskParticipant()
	sig, e := newIdentitySignatures()
	if e != nil {
		return nil, e
	}
	codec, e := canonical.NewMPCEnvelopeCodec()
	if e != nil {
		return nil, e
	}
	rounds, e := crypt.NewMPCEnvelopeSignatures(codec)
	if e != nil {
		return nil, e
	}
	gate, e := app.NewGate(store, host, node, sig, cfg.InstanceID, cfg.NodeRole, time.Now, codec, rounds)
	if e != nil {
		return nil, e
	}
	return transport.NewTaskTransport(node, gate, host, cfg.PeerEndpoints, newEntropySource(), algorithm)
}
