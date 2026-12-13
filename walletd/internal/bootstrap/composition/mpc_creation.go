package composition

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"time"
)

type protectedKeygen struct {
	mpc.Protocol
	logger *slog.Logger
	role   core.NodeRole
	*wallet.MPCCreation
}

func newProtectedKeygen(store storage.UnitOfWork, keys *keyruntime.KeyRuntime, role core.NodeRole, files files.RecoveryStore) (*protectedKeygen, error) {
	c, e := wallet.NewMPCCreation(store, role, newEnvelopeCipher(), keys.OpenMPCProtection, tauruscmp.RecoveryCodec{}, backupkey.Local{}, files, tauruscmp.ConfigEncodingVersion, tauruscmp.LibraryCommit)
	if e != nil {
		return nil, e
	}
	engine, e := tauruscmp.NewKeygen(role, c.Stage)
	if e != nil {
		return nil, e
	}
	return &protectedKeygen{Protocol: engine, MPCCreation: c, role: role}, nil
}

func (g *protectedKeygen) Execute(ctx context.Context, d m.Descriptor, wire mpc.MessageIO) (mpc.Result, error) {
	if g.logger == nil {
		return g.Protocol.Execute(ctx, d, wire)
	}
	trace := op.RequestTraceID(d.Scope.Operation.WalletCreationID)
	start := time.Now()
	g.logger.Info("wallet creation", "role", g.role, "trace", trace, "stage", "KEYGEN_RUNNING")
	result, err := g.Protocol.Execute(ctx, d, wire)
	if err != nil {
		g.logger.Warn("wallet creation", "role", g.role, "trace", trace, "stage", "KEYGEN_FAILED", "elapsed_ms", time.Since(start).Milliseconds())
	} else {
		g.logger.Info("wallet creation", "role", g.role, "trace", trace, "stage", "KEYGEN_COMPLETED", "elapsed_ms", time.Since(start).Milliseconds())
	}
	return result, err
}
