package identity

import (
	"crypto/sha256"
	"encoding/binary"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// Parameters bind the non-secret key-preparation stage. Owner/device identity
// registration is a later stage of the SAME operation, not completed here.
type InstanceInitParameters struct {
	InstanceID  domaincore.InstanceID
	NodeRole    domaincore.NodeRole
	Environment string
}

func (p InstanceInitParameters) Validate() error {
	if !p.InstanceID.Valid() || !p.NodeRole.IsInstanceRole() || !domaincore.ValidToken(p.Environment, domaincore.MaxEnvironmentBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// BindingHash is versioned and intentionally excludes passwords, password
// hashes, random wrapping parameters and the caller's proposed OperationID.
func (p InstanceInitParameters) BindingHash() ([32]byte, error) {
	if err := p.Validate(); err != nil {
		return [32]byte{}, err
	}
	b := []byte("walletd/instance-init-key-stage/v1\x00")
	for _, field := range []string{string(p.InstanceID), string(p.NodeRole), p.Environment, secretmodel.ProtectorPassword} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(field)))
		b = append(b, field...)
	}
	return sha256.Sum256(b), nil
}

type InstanceInitRequest struct {
	InstanceInitParameters
	OperationID domaincore.OperationID
	Password    secretmodel.SecretBytes
}

func (r InstanceInitRequest) Validate() error {
	if err := r.InstanceInitParameters.Validate(); err != nil {
		return err
	}
	if !r.OperationID.Valid() || r.Password.Len() == 0 || r.Password.Len() > secretmodel.MaxPasswordBytes {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Result is public progress only, never an envelope/handle/credential. KeyPrepared
// does NOT mean identity initialization completed or the instance is unsealed.
type InstanceInitResult struct {
	InstanceID        domaincore.InstanceID
	OperationID       domaincore.OperationID
	InstanceState     domaincore.InstanceState
	OperationState    domaincore.OperationState
	KeyPrepared       bool
	DataKeyVersion    secretmodel.DataKeyVersion
	CredentialVersion domaincore.StateVersion
}
