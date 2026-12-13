package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"time"
)

// Only public commitments cross this repository boundary. The full private
// Config uses SecretBlobStore and a fresh, independently wrapped wallet key.
type ConfigCandidate struct {
	Descriptor, ConfigID, ChainHash, EnvelopeHash identity.MessageDigest
	RootPublic                                    [33]byte
}
type ConfigBackupRecord struct {
	FileVerifiedAt identity.MessageTime
	Package        wm.ConfigBackup
	Verified       bool
	Attested       bool
}
type ConfigDisposition struct {
	Nomination peering.KeygenNomination
	Proof      identity.SignedPeerEnvelope
}
type MPCConfigStore interface {
	CheckBindingRenewal(context.Context, core.WalletRef) error
	NoResult(context.Context, m.Record) error
	Disposition(context.Context, m.Record, core.NodeRole) (ConfigDisposition, error)
	SaveDisposition(context.Context, m.Record, core.NodeRole, ConfigDisposition) (ConfigDisposition, error)
	StoreBackup(context.Context, string, wm.ConfigBackup) error
	Backup(context.Context, string) (ConfigBackupRecord, error)
	MarkBackupVerified(context.Context, string, wm.ConfigBackup, identity.SignedPeerEnvelope) error
	Reserve(context.Context, core.WalletRef, core.OperationID, time.Time) error
	Owns(context.Context, core.WalletRef, core.OperationID) error
	Activate(context.Context, m.Record, wm.CreationMaterial) error
	Active(context.Context, core.WalletRef) (wm.CreationMaterial, error)
	ActiveSource(context.Context, core.WalletRef) (m.Record, wm.CreationMaterial, error)
	ClaimRoot(context.Context, m.Record, ConfigCandidate) error
	Stage(context.Context, m.Record, ConfigCandidate) error
	Candidate(context.Context, string) (ConfigCandidate, error)
	StageRefresh(context.Context, m.Record, ConfigCandidate) error
	RefreshCandidate(context.Context, string) (ConfigCandidate, error)
}
