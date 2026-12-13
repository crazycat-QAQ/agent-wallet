package identity

import (
	"crypto/sha256"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"strings"
)

// These values describe untrusted signed messages, NOT authenticated principals.
// Validate checks structure only. Signature, body commitment, trust-root/binding,
// clock skew, replay and API authorization must be verified by later services.
type MessageDomain string

type SignatureAlgorithm string

type SigningKeyID [32]byte

type MessageDigest [32]byte

// ProofDigest commits the canonical signed envelope, including its signature.
func ProofDigest(domain MessageDomain, wire []byte) MessageDigest {
	h := sha256.New()
	h.Write([]byte("agent-wallet/authenticated-proof/v1\x00"))
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(wire)
	return MessageDigest(h.Sum(nil))
}

type MessageSignature [64]byte

type MessageTime uint64

type BodyType string

type ResourceKind string

const MessageVersionV1 uint64 = 1

const AlgorithmEd25519 SignatureAlgorithm = "ed25519"

const DomainAgentRequest MessageDomain = "agent-wallet/agent-request/v1"

const DomainOwnerCommand MessageDomain = "agent-wallet/owner-command/v1"

const DomainPeerEnvelope MessageDomain = "agent-wallet/device-envelope/v1"

const DomainRecoveryCommand MessageDomain = "agent-wallet/recovery-command/v1"

// Audit remains reserved for its own typed schema; neither domain is
// interchangeable with the request envelopes implemented here.
const DomainAuditEvent MessageDomain = "agent-wallet/audit-event/v1"

// Policy's typed schema lives in domain/policy and PolicyManifestCodec.
// The original four request-envelope codecs still reject this domain.
const DomainPolicyManifest MessageDomain = "agent-wallet/policy-manifest/v1"

const ResourceInstance ResourceKind = "instance"

const ResourceWallet ResourceKind = "wallet"

const MaxMessageTime MessageTime = 253402300799999

const MaxBodyTypeBytes = 96

// MessageResource refers to the original target/authority instance. Forwarding
// an original proof to a peer must preserve it, not substitute the verifier ID.
type MessageResource struct {
	Kind       ResourceKind
	InstanceID domaincore.InstanceID
	WalletID   domaincore.WalletID // Empty only for an instance-scoped message.
}

func (r MessageResource) Validate() error {
	if !r.InstanceID.Valid() {
		return domaincore.ErrInvalidArgument
	}
	switch r.Kind {
	case ResourceInstance:
		if r.WalletID != "" {
			return domaincore.ErrScopeMismatch
		}
	case ResourceWallet:
		if !r.WalletID.Valid() {
			return domaincore.ErrInvalidArgument
		}
	default:
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// BodyType is a bounded, case-sensitive versioned schema label, e.g.
// "wallet.read.v1". Syntax acceptance does not register a body schema/action.
// A later handler must require its exact known type and recompute BodyHash.
func (b BodyType) Valid() bool {
	s := string(b)
	if len(s) > MaxBodyTypeBytes || !strings.HasSuffix(s, ".v1") {
		return false
	}
	parts := strings.Split(strings.TrimSuffix(s, ".v1"), ".")
	for _, part := range parts {
		if len(part) == 0 || part[0] < 'a' || part[0] > 'z' {
			return false
		}
		for i := 1; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Signature metadata is inside the signed message, including the credential
// version. The signature bytes themselves live outside the signing payload.
// Fixed arrays copy by value and cannot carry variable-length opaque bodies.
type MessageHeader struct {
	APIVersion        uint64
	Domain            MessageDomain
	Environment       string
	Resource          MessageResource
	Algorithm         SignatureAlgorithm
	KeyID             SigningKeyID
	CredentialVersion domaincore.StateVersion
	BodyType          BodyType
	BodyHash          MessageDigest
}

func (h MessageHeader) validate(expected MessageDomain) error {
	if h.APIVersion != MessageVersionV1 || h.Domain != expected ||
		!domaincore.ValidToken(h.Environment, domaincore.MaxEnvironmentBytes) || h.Algorithm != AlgorithmEd25519 ||
		h.KeyID == (SigningKeyID{}) || !messageCounter(uint64(h.CredentialVersion)) ||
		!h.BodyType.Valid() || h.BodyHash == (MessageDigest{}) {
		return domaincore.ErrInvalidArgument
	}
	return h.Resource.Validate()
}

type SessionReplay struct {
	MessageID string
	SessionID string
	Sequence  uint64
	IssuedAt  MessageTime
	Expiry    MessageTime
}

func (p SessionReplay) Validate() error {
	if !domaincore.ValidToken(p.MessageID, domaincore.MaxIdentifierBytes) || !domaincore.ValidToken(p.SessionID, domaincore.MaxIdentifierBytes) ||
		!messageCounter(p.Sequence) || !messageWindow(p.IssuedAt, p.Expiry) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type RequestBinding struct {
	RequestID      string
	IdempotencyKey string
}

func (b RequestBinding) Validate() error {
	if !domaincore.ValidToken(b.RequestID, domaincore.MaxIdentifierBytes) || !domaincore.ValidToken(b.IdempotencyKey, domaincore.MaxIdempotencyKeyBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type AgentRequest struct {
	Header  MessageHeader
	AgentID string
	Replay  SessionReplay
	Request RequestBinding
}

func (m AgentRequest) Validate() error {
	if err := m.Header.validate(DomainAgentRequest); err != nil {
		return err
	}
	if m.Header.Resource.Kind != ResourceWallet {
		return domaincore.ErrScopeMismatch
	}
	if !domaincore.ValidToken(m.AgentID, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	if err := m.Replay.Validate(); err != nil {
		return err
	}
	return m.Request.Validate()
}

// Owner replay is an instance/credential command chain, not an Agent session.
// Sequence 1 carries an explicit all-zero genesis hash. Accepting a new chain
// head/credential generation still requires authoritative replay state.
type OwnerCommand struct {
	Header              MessageHeader
	MessageID           string
	Request             RequestBinding
	CommandSequence     uint64
	PreviousCommandHash MessageDigest
	IssuedAt            MessageTime
	Expiry              MessageTime
}

func (m OwnerCommand) Validate() error { return m.validate(DomainOwnerCommand) }

func (m OwnerCommand) validate(expected MessageDomain) error {
	if err := m.Header.validate(expected); err != nil {
		return err
	}
	if !domaincore.ValidToken(m.MessageID, domaincore.MaxIdentifierBytes) || !messageCounter(m.CommandSequence) ||
		!messageWindow(m.IssuedAt, m.Expiry) ||
		(m.CommandSequence == 1) != (m.PreviousCommandHash == (MessageDigest{})) {
		return domaincore.ErrInvalidArgument
	}
	return m.Request.Validate()
}

// Recovery keeps Owner identity and its command-chain semantics, with a distinct
// Go type and domain. It does not implement or authorize recovery/cancellation.
type RecoveryCommand OwnerCommand

func (m RecoveryCommand) Validate() error {
	return OwnerCommand(m).validate(DomainRecoveryCommand)
}

type PeerEnvelope struct {
	Header           MessageHeader
	SenderInstanceID domaincore.InstanceID
	SenderDeviceID   string
	SenderRole       domaincore.NodeRole
	Replay           SessionReplay
	Request          RequestBinding
}

func (m PeerEnvelope) Validate() error {
	if err := m.Header.validate(DomainPeerEnvelope); err != nil {
		return err
	}
	if !m.SenderInstanceID.Valid() || m.SenderInstanceID == m.Header.Resource.InstanceID ||
		!domaincore.ValidToken(m.SenderDeviceID, domaincore.MaxIdentifierBytes) || !(m.SenderRole.Valid() || m.SenderRole == domaincore.RoleBackup && m.Header.BodyType == "backup.receipt.v1") {
		return domaincore.ErrInvalidArgument
	}
	if err := m.Replay.Validate(); err != nil {
		return err
	}
	return m.Request.Validate()
}

type SignedAgentRequest struct {
	Message   AgentRequest
	Signature MessageSignature
}

type SignedOwnerCommand struct {
	Message   OwnerCommand
	Signature MessageSignature
}

type SignedRecoveryCommand struct {
	Message   RecoveryCommand
	Signature MessageSignature
}

type SignedPeerEnvelope struct {
	Message   PeerEnvelope
	Signature MessageSignature
}

func (m SignedAgentRequest) Validate() error {
	if m.Signature == (MessageSignature{}) {
		return domaincore.ErrInvalidArgument
	}
	return m.Message.Validate()
}

func (m SignedOwnerCommand) Validate() error {
	if m.Signature == (MessageSignature{}) {
		return domaincore.ErrInvalidArgument
	}
	return m.Message.Validate()
}

func (m SignedRecoveryCommand) Validate() error {
	if m.Signature == (MessageSignature{}) {
		return domaincore.ErrInvalidArgument
	}
	return m.Message.Validate()
}

func (m SignedPeerEnvelope) Validate() error {
	if m.Signature == (MessageSignature{}) {
		return domaincore.ErrInvalidArgument
	}
	return m.Message.Validate()
}

func messageCounter(v uint64) bool { return v > 0 && v <= domaincore.MaxVersion }

func messageWindow(issued, expiry MessageTime) bool {
	return issued > 0 && expiry > issued && expiry <= MaxMessageTime
}
