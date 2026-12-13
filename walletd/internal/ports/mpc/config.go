package mpc

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// ConfigScope identifies a long-lived root and the two parties that own it.
// Session IDs and grant expiry belong to an attempt, not to a stored share.
type ConfigScope struct {
	ProtocolID                    string
	Environment                   string
	WalletID                      core.WalletID
	KeyRef                        string
	LocalInstance, PolicyInstance core.InstanceID
	LocalParty, PolicyParty       string
	Role                          core.NodeRole
}

func (s ConfigScope) Validate() error {
	if s.ProtocolID != pairing.ProtocolCMP || !core.ValidToken(s.Environment, core.MaxEnvironmentBytes) || !s.WalletID.Valid() || !core.ValidToken(s.KeyRef, core.MaxIdentifierBytes) ||
		!s.Role.Valid() || !s.LocalInstance.Valid() || !s.PolicyInstance.Valid() || s.LocalInstance == s.PolicyInstance ||
		!core.ValidToken(s.LocalParty, core.MaxIdentifierBytes) || !core.ValidToken(s.PolicyParty, core.MaxIdentifierBytes) || s.LocalParty == s.PolicyParty {
		return core.ErrScopeMismatch
	}
	return nil
}
func ConfigScopeFor(d mpcsession.Descriptor, role core.NodeRole) (ConfigScope, error) {
	if d.Validate() != nil || !role.Valid() || d.Scope.ProtocolID != pairing.ProtocolCMP {
		return ConfigScope{}, core.ErrScopeMismatch
	}
	return ConfigScope{ProtocolID: d.Scope.ProtocolID, Environment: d.Scope.Environment, WalletID: d.Scope.WalletID, KeyRef: d.Scope.KeyRef, LocalInstance: d.Local.Device.Instance, PolicyInstance: d.Policy.Device.Instance, LocalParty: d.Local.PartyID, PolicyParty: d.Policy.PartyID, Role: role}, nil
}

// ConfigInfo is public metadata derived from an inspected Config.
type ConfigInfo struct {
	Scope                      ConfigScope
	LibraryCommit              string
	EncodingVersion, Threshold uint32
	RootPublicKey              [33]byte
	OwnPublicShare             [33]byte
	ConfigID                   identity.MessageDigest
	ChainKeyHash               identity.MessageDigest
}

type ConfigInspector func(context.Context, ConfigScope, secret.SecretBytes, identity.MessageDigest) (ConfigInfo, error)

// StageCandidate borrows the complete Config only during this call. Its owner
// destroys the buffer on return, including failure. A storage implementation
// must durably encrypt/stage it before acknowledging; no wallet activation is
// implied by a successful protocol result.
type StageCandidate func(context.Context, mpcsession.Descriptor, ConfigInfo, secret.SecretBytes) error
