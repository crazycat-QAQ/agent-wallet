package management

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// BindingApplication is an Owner-authorized handoff, independent of active credentials.
type BindingApplication struct {
	Type        identity.BodyType `cbor:"1,keyasint"`
	Version     uint64            `cbor:"2,keyasint"`
	Environment string            `cbor:"3,keyasint"`
	Instance    core.InstanceID   `cbor:"4,keyasint"`
	Wallet      core.WalletID     `cbor:"5,keyasint"`
	Operation   core.OperationID  `cbor:"6,keyasint"`
	Application string            `cbor:"7,keyasint"`
	Manifest    []byte            `cbor:"8,keyasint,omitempty"`
	Hash        []byte            `cbor:"9,keyasint,omitempty"`
	Public      []byte            `cbor:"10,keyasint,omitempty"`
	Expires     int64             `cbor:"11,keyasint,omitempty"`
	Recovery    *BindingRecovery  `cbor:"12,keyasint,omitempty"`
}
type BindingRecovery struct {
	ID     core.OperationID `cbor:"1,keyasint,omitempty" json:"recovery_id"`
	Source core.InstanceID  `cbor:"2,keyasint,omitempty" json:"source_instance"`
	Target core.InstanceID  `cbor:"3,keyasint,omitempty" json:"new_instance"`
	KeyRef string           `cbor:"4,keyasint,omitempty" json:"key_ref"`
}
type BindingDraft struct {
	KeyID identity.SigningKeyID
	Body  []byte
	Proof []byte
}

type HandoffView struct {
	Application  string           `json:"application_id"`
	Hash         string           `json:"manifest_hash"`
	Expires      int64            `json:"expires_at,omitempty"`
	State        string           `json:"state,omitempty"`
	Manifest     []byte           `json:"manifest,omitempty"`
	Proof        []byte           `json:"proof,omitempty"`
	Issued       int64            `json:"issued_at,omitempty"`
	ProofExpires int64            `json:"proof_expires_at,omitempty"`
	Recovery     *BindingRecovery `json:"recovery,omitempty"`
}

type InstallationResult struct {
	OriginalExpired bool   `json:"original_expired"`
	HeadSequence    string `json:"head_sequence"`
	HeadHash        string `json:"head_hash"`

	Query     string `json:"query_id"`
	Operation string `json:"operation_id"`
	Hash      string `json:"command_hash"`
	State     string `json:"phase"`
	Result    []byte `json:"result,omitempty"`
}
