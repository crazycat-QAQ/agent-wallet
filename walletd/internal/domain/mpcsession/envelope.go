// Package mpcsession defines untrusted, algorithm-independent MPC facts.
// Shape validation never establishes peer or operation authorization.
package mpcsession

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
)

const HeaderDomain = "agent-wallet/mpc-envelope-header/v1"
const EnvelopeDomain = "agent-wallet/mpc-envelope/v1"
const PayloadDomain = "agent-wallet/mpc-payload/v1"
const ProtocolVersionV1 uint64 = 1
const MaxHeaderBytes = 8192
const MaxPayloadBytes = 1 << 20
const MaxEnvelopeBytes = MaxHeaderBytes + MaxPayloadBytes + 256
const MaxRound uint64 = 65535
const MaxMessageLifetimeMillis identity.MessageTime = 60_000

type OperationKind string

const Sign OperationKind = "SIGN"
const Keygen OperationKind = "KEYGEN"
const Refresh OperationKind = "REFRESH"

func (k OperationKind) Valid() bool { return k == Sign || k == Keygen || k == Refresh }

// Closed union: every unused branch must be zero. Keygen's absent config/plan
// cannot weaken Sign's authorization commitments.
type OperationContext struct {
	Kind                     OperationKind
	RequestID                string
	PlanHash                 identity.MessageDigest
	ActiveConfigID           string
	AuthorizationKind        signing.AuthorizationKind
	RequestProofHash         identity.MessageDigest
	AuthorizationReceiptHash identity.MessageDigest
	WalletCreationID         string
	RefreshSessionID         string
	OldActiveConfigID        string
	OwnerCommandHash         identity.MessageDigest
}

func (c OperationContext) Validate() error {
	clean := OperationContext{Kind: c.Kind}
	switch c.Kind {
	case Sign:
		if !token(c.RequestID) || !token(c.ActiveConfigID) || c.PlanHash == (identity.MessageDigest{}) || c.RequestProofHash == (identity.MessageDigest{}) || c.AuthorizationReceiptHash == (identity.MessageDigest{}) {
			return core.ErrInvalidArgument
		}
		switch c.AuthorizationKind {
		case signing.AuthorizationAgent, signing.AuthorizationOwnerRecovery, signing.AuthorizationRepairAgent, signing.AuthorizationRepairOwner:
		default:
			return core.ErrInvalidArgument
		}
		clean.RequestID, clean.PlanHash, clean.ActiveConfigID = c.RequestID, c.PlanHash, c.ActiveConfigID
		clean.AuthorizationKind, clean.RequestProofHash, clean.AuthorizationReceiptHash = c.AuthorizationKind, c.RequestProofHash, c.AuthorizationReceiptHash
	case Keygen:
		if !token(c.WalletCreationID) || c.OwnerCommandHash == (identity.MessageDigest{}) {
			return core.ErrInvalidArgument
		}
		clean.WalletCreationID, clean.OwnerCommandHash = c.WalletCreationID, c.OwnerCommandHash
	case Refresh:
		if !ValidSessionID(c.RefreshSessionID) || !token(c.OldActiveConfigID) || c.OwnerCommandHash == (identity.MessageDigest{}) {
			return core.ErrInvalidArgument
		}
		clean.RefreshSessionID, clean.OldActiveConfigID, clean.OwnerCommandHash = c.RefreshSessionID, c.OldActiveConfigID, c.OwnerCommandHash
	default:
		return core.ErrInvalidArgument
	}
	if c != clean {
		return core.ErrInvalidArgument
	}
	return nil
}

func token(s string) bool { return core.ValidToken(s, core.MaxIdentifierBytes) }

// Shape only; randomness and permanent uniqueness require the later store.
func ValidSessionID(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}

type Scope struct {
	ProtocolVersion      uint64
	ProtocolID           string
	Environment          string
	WalletID             core.WalletID
	KeyRef               string
	SessionID            string
	WalletBindingHash    identity.MessageDigest
	WalletBindingVersion core.StateVersion
	ParticipantSet       [2]string // ascending PartyID, not arrival order
	Operation            OperationContext
}

func (s Scope) Validate() error {
	if s.ProtocolVersion != ProtocolVersionV1 || len(s.ProtocolID) > core.MaxIdentifierBytes || !core.ValidToken(s.Environment, core.MaxEnvironmentBytes) || !s.WalletID.Valid() || !token(s.KeyRef) || !ValidSessionID(s.SessionID) || s.WalletBindingHash == (identity.MessageDigest{}) || s.WalletBindingVersion == 0 || uint64(s.WalletBindingVersion) > core.MaxVersion || !token(s.ParticipantSet[0]) || !token(s.ParticipantSet[1]) || s.ParticipantSet[0] >= s.ParticipantSet[1] || s.Operation.Validate() != nil {
		return core.ErrInvalidArgument
	}
	// Syntax does not register a protocol or grant permission to run it.
	for _, part := range strings.Split(s.ProtocolID, "/") {
		if !token(part) {
			return core.ErrInvalidArgument
		}
	}
	return nil
}

type Sender struct {
	InstanceID        core.InstanceID
	DeviceID          string
	PartyID           string
	Role              core.NodeRole
	KeyID             identity.SigningKeyID
	CredentialVersion identity.CredentialVersion
}

func (s Sender) Validate() error {
	if !s.InstanceID.Valid() || !token(s.DeviceID) || !token(s.PartyID) || !s.Role.Valid() || s.KeyID == (identity.SigningKeyID{}) || !s.CredentialVersion.Valid() {
		return core.ErrInvalidArgument
	}
	return nil
}

type Header struct {
	Scope               Scope
	Sender              Sender
	Round               uint64
	MessageType         string
	MessageID           string
	Broadcast           bool
	PayloadHash         identity.MessageDigest
	PayloadBytes        uint64
	IssuedAt, ExpiresAt identity.MessageTime
}

func (h Header) Validate() error {
	if h.Scope.Validate() != nil || h.Sender.Validate() != nil || h.Sender.PartyID != h.Scope.ParticipantSet[0] && h.Sender.PartyID != h.Scope.ParticipantSet[1] || h.Round > MaxRound || !token(h.MessageType) || !token(h.MessageID) || h.PayloadHash == (identity.MessageDigest{}) || h.PayloadBytes > MaxPayloadBytes || h.IssuedAt == 0 || h.ExpiresAt <= h.IssuedAt || h.ExpiresAt > identity.MaxMessageTime || h.ExpiresAt-h.IssuedAt > MaxMessageLifetimeMillis {
		return core.ErrInvalidArgument
	}
	return nil
}
func (h Header) ValidateAt(now identity.MessageTime) error {
	if h.Validate() != nil || now == 0 || now > identity.MaxMessageTime {
		return core.ErrInvalidArgument
	}
	if now < h.IssuedAt || now >= h.ExpiresAt {
		return core.ErrAuthenticationExpired
	}
	return nil
}

// Opaque payloads are owned copies, excluded from formatting/generic encoding.
// Only explicit PayloadBytes and the typed wire codec may expose them.
type Envelope struct {
	Header    Header
	Signature identity.MessageSignature
	payload   []byte
	destroyed bool
}

func NewEnvelope(h Header, payload []byte, signature identity.MessageSignature) (Envelope, error) {
	if h.Validate() != nil || uint64(len(payload)) != h.PayloadBytes || len(payload) > MaxPayloadBytes || signature == (identity.MessageSignature{}) {
		return Envelope{}, core.ErrInvalidArgument
	}
	return Envelope{Header: h, Signature: signature, payload: append([]byte{}, payload...)}, nil
}
func (e Envelope) Validate() error {
	if e.destroyed || e.Header.Validate() != nil || uint64(len(e.payload)) != e.Header.PayloadBytes || e.Signature == (identity.MessageSignature{}) {
		return core.ErrInvalidArgument
	}
	return nil
}
func (e Envelope) PayloadBytes() []byte {
	if e.Validate() != nil {
		return nil
	}
	return append([]byte{}, e.payload...)
}
func (e Envelope) Clone() (Envelope, error) {
	if e.Validate() != nil {
		return Envelope{}, core.ErrInvalidArgument
	}
	return NewEnvelope(e.Header, e.payload, e.Signature)
}
func (e *Envelope) Destroy() {
	if e != nil {
		clear(e.payload)
		e.payload, e.destroyed = nil, true
	}
}
func (Envelope) String() string                 { return "MPCEnvelope{redacted}" }
func (e Envelope) GoString() string             { return e.String() }
func (e Envelope) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte(e.String())) }
func (e Envelope) LogValue() slog.Value         { return slog.StringValue(e.String()) }
func (Envelope) MarshalJSON() ([]byte, error)   { return nil, core.ErrInvalidMessageEncoding }
func (Envelope) MarshalText() ([]byte, error)   { return nil, core.ErrInvalidMessageEncoding }
func (Envelope) MarshalBinary() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (Envelope) GobEncode() ([]byte, error)     { return nil, core.ErrInvalidMessageEncoding }

// Protocol-supplied metadata only. The gate selects scope, signer and time.
type Round struct {
	Number    uint64
	Type, ID  string
	Broadcast bool
}
