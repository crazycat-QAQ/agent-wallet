package address

import (
	"crypto/sha256"
	"encoding/binary"
	"time"

	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Scope binds stable public ownership and a trusted allocation prefix. It does
// not contain a lease, password, WDK version or caller-selected private material.
type Scope struct {
	Wallet           core.WalletRef
	Selection        chain.Selection
	KeyRef           string
	RootIdentityHash [32]byte
	BackendID        string
	Scheme           string
	Prefix           wallet.DerivationPath
}

func (s Scope) Validate() error {
	if s.Wallet.Validate() != nil || s.Selection.Validate() != nil || !core.ValidToken(s.KeyRef, 128) || s.RootIdentityHash == ([32]byte{}) || !chain.ValidProtocolID(s.BackendID) || !chain.ValidProtocolID(s.Scheme) || s.Prefix.Validate() != nil || s.Prefix.Depth() >= wallet.MaxDerivationDepth {
		return core.ErrInvalidArgument
	}
	return nil
}

// Hash is an internal v1 allocation-body commitment, not a wire PlanHash.
func (s Scope) Hash() ([32]byte, error) {
	if err := s.Validate(); err != nil {
		return [32]byte{}, err
	}
	b := []byte("walletd/address-allocation/scope/v1\x00")
	for _, v := range []string{string(s.Wallet.InstanceID), string(s.Wallet.WalletID), s.Selection.Chain.Namespace, s.Selection.Chain.Reference, s.Selection.Profile.ID, s.KeyRef, s.BackendID, s.Scheme, s.Prefix.String()} {
		b = binary.BigEndian.AppendUint64(b, uint64(len(v)))
		b = append(b, v...)
	}
	b = binary.BigEndian.AppendUint32(b, s.Selection.Profile.RulesVersion)
	b = append(b, s.RootIdentityHash[:]...)
	return sha256.Sum256(b), nil
}

func (s Scope) Path(index uint32) (wallet.DerivationPath, error) {
	if s.Validate() != nil || index > wallet.MaxDerivationIndex {
		return wallet.DerivationPath{}, core.ErrInvalidArgument
	}
	indices, err := s.Prefix.Indices()
	if err != nil {
		return wallet.DerivationPath{}, err
	}
	return wallet.DerivationPathFromIndices(append(indices, index))
}

// Cursor is a provisional observation. Only Repository.Create consumes an
// index. Next==2^31 is exhausted; indexes are never wrapped, skipped or reused.
type Cursor struct {
	Scope   Scope
	Next    uint64
	Version core.StateVersion
}

func (c Cursor) Validate() error {
	if c.Scope.Validate() != nil || c.Next > uint64(wallet.HardenedDerivationBit) || uint64(c.Version) != c.Next {
		return core.ErrInvalidArgument
	}
	return nil
}

const StateAllocated = "ALLOCATED"

// Record is the immutable public outcome of a dedicated allocation operation.
// OperationID is the instance-scoped idempotency key; it is not a legacy
// INSTANCE_INIT/WALLET_CREATE OperationRecord or an authorization capability.
type Record struct {
	ConfigID          [32]byte // Config used at MPC allocation, independent of the durable path/cursor identity.
	Ref               Ref
	OperationID       core.OperationID
	Scope             Scope
	Index             uint32
	Path              wallet.DerivationPath
	PublicKey         [33]byte
	NormalizedAddress string
	State             string
	Version           core.StateVersion
	CreatedAt         time.Time
}

func (r Record) Validate() error {
	if (r.Scope.BackendID == wallet.MPCBackendID) != (r.ConfigID != [32]byte{}) || r.Ref.Validate() != nil || !r.OperationID.Valid() || r.Scope.Validate() != nil || r.Ref.Wallet != r.Scope.Wallet || r.Index > wallet.MaxDerivationIndex || r.Path.Validate() != nil || (r.PublicKey[0] != 2 && r.PublicKey[0] != 3) || len(r.NormalizedAddress) == 0 || len(r.NormalizedAddress) > 256 || r.State != StateAllocated || r.Version != 1 || !core.ValidTime(r.CreatedAt) {
		return core.ErrInvalidArgument
	}
	for _, b := range []byte(r.NormalizedAddress) {
		if b < 33 || b > 126 {
			return core.ErrInvalidArgument
		}
	}
	p, e := r.Scope.Path(r.Index)
	if e != nil || p != r.Path {
		return core.ErrInvalidArgument
	}
	return nil
}

// PlanBinding returns the complete public ownership commitment already recorded
// by allocation. It does not establish current authorization or key access.
func (r Record) PlanBinding() chain.PlanBinding {
	return chain.PlanBinding{Selection: r.Scope.Selection, Wallet: r.Ref.Wallet, AddressID: r.Ref.AddressID, KeyRef: r.Scope.KeyRef, RootIdentityHash: r.Scope.RootIdentityHash, BackendID: r.Scope.BackendID, DerivationScheme: r.Scope.Scheme, DerivationPath: r.Path.String()}
}
