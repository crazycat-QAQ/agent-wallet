package identity

import (
	"context"
	"encoding/hex"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

// Public local identity. Credential v1 refers to the initial immutable receipt;
// active credential rotation is implemented separately, never inferred here.
type DeviceIdentity struct {
	ID                string // Stable initial DeviceID across key generations.
	InstanceID        domaincore.InstanceID
	NodeRole          domaincore.NodeRole
	Environment       string
	PublicKey         IdentityPublicKey
	KeyID             SigningKeyID
	CredentialVersion domaincore.StateVersion
}

// v1 DeviceID is the lowercase hex KeyID, independent of display names.
func (i DeviceIdentity) DeviceID() string {
	if i.ID != "" {
		return i.ID
	}
	return hex.EncodeToString(i.KeyID[:])
}

// DeviceKeyHandle is a short-lived signing capability, NOT a data-key handle.
// It exposes no seed, arbitrary digest signing, Derive or secret callback.
// Identity remains public after Destroy; it does not prove current permission.
type DeviceKeyHandle interface {
	Identity() DeviceIdentity
	SignPeerEnvelope(context.Context, PeerEnvelope) (SignedPeerEnvelope, error)
	Destroy()
	fmt.Formatter
	slog.LogValuer
	MarshalJSON() ([]byte, error)
	MarshalText() ([]byte, error)
	MarshalBinary() ([]byte, error)
	GobEncode() ([]byte, error)
}
