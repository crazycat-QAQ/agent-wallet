// Package address owns allocation/idempotency, not chain signing or API authority.
package address

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	chainports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/chain"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"time"
)

// Request is internal. OperationID must be assigned/scoped by the authenticated
// use case (API integration is later); it must never come from an unauthenticated
// handler. A lease is a server capability, not an external bearer field.
type Request struct {
	Wallet      core.WalletRef
	Selection   chain.Selection
	OperationID core.OperationID
	Lease       secret.WalletUnlockLease
}

func (q Request) Validate() error {
	if q.Wallet.Validate() != nil || q.Selection.Validate() != nil || !q.OperationID.Valid() || q.Lease.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if q.Lease.Ref != q.Wallet {
		return core.ErrScopeMismatch
	}
	return nil
}
func (Request) MarshalJSON() ([]byte, error)   { return nil, core.ErrSecretEncoding }
func (Request) MarshalText() ([]byte, error)   { return nil, core.ErrSecretEncoding }
func (Request) MarshalBinary() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (Request) GobEncode() ([]byte, error)     { return nil, core.ErrSecretEncoding }
func (Request) Format(f fmt.State, _ rune)     { _, _ = f.Write([]byte("[REDACTED ADDRESS REQUEST]")) }
func (Request) LogValue() slog.Value           { return slog.StringValue("[REDACTED ADDRESS REQUEST]") }

type Source struct {
	ConfigID         [32]byte
	Root             wallet.RootKeyBinding
	BackendID        string
	RootIdentityHash [32]byte
}

// Runtime is fixed to the same store/cache that creates the session. Sessions
// keep the lease borrowed through COMMIT, exposing only detached public output.
type Runtime interface {
	ports.UnitOfWork
	BeginAddressDerivation(context.Context, core.WalletRef, secret.WalletUnlockLease) (Session, error)
}
type Session interface {
	fmt.Formatter
	slog.LogValuer
	MarshalJSON() ([]byte, error)
	MarshalText() ([]byte, error)
	MarshalBinary() ([]byte, error)
	GobEncode() ([]byte, error)
	Context() context.Context
	Source() Source
	DerivePublic(wallet.DerivationPath) (wallet.DerivedPublicKey, error)
	Check(ports.TxPorts) error
	Close()
}

// Allocation shares the address ledger across the Local HD and MPC backends. A chain codec
// owns canonical addresses; an explicit trusted prefix owns path policy. The
// shared workflow has no EVM value, path default or SDK type. Registry resolution
// and exact descriptor/capability matching precede all private operations.
type Allocation struct {
	runtime      Runtime
	profiles     chainports.ProfileResolver
	capabilities chain.KeyCapabilities
	codec        chainports.AddressCodec
	descriptor   chain.Descriptor
	prefix       wallet.DerivationPath
	now          func() time.Time
	serial       chan struct{}
}

func NewLocalHDDerivation(r Runtime, p chainports.ProfileResolver, c chain.KeyCapabilities, codec chainports.AddressCodec, prefix wallet.DerivationPath, now func() time.Time) (*Allocation, error) {
	return newDerivation(r, p, c, codec, prefix, now, wallet.LocalHDBackendID)
}
func NewMPCDerivation(r Runtime, p chainports.ProfileResolver, c chain.KeyCapabilities, codec chainports.AddressCodec, prefix wallet.DerivationPath, now func() time.Time) (*Allocation, error) {
	return newDerivation(r, p, c, codec, prefix, now, wallet.MPCBackendID)
}
func newDerivation(r Runtime, p chainports.ProfileResolver, c chain.KeyCapabilities, codec chainports.AddressCodec, prefix wallet.DerivationPath, now func() time.Time, backend string) (*Allocation, error) {
	if r == nil || p == nil || codec == nil || now == nil || prefix.Validate() != nil || prefix.Depth() >= wallet.MaxDerivationDepth || c.BackendID != backend {
		return nil, core.ErrInvalidArgument
	}
	indices, e := prefix.Indices()
	if e != nil {
		return nil, e
	}

	descriptor := codec.Descriptor()
	if descriptor.Validate() != nil || c.Validate() != nil || descriptor.Signing != c.Signing || descriptor.DerivationScheme != c.DerivationScheme {
		return nil, core.ErrInvalidArgument
	}
	for _, index := range append(indices, 0) {
		if index&wallet.HardenedDerivationBit != 0 && !c.DerivesHardened || index&wallet.HardenedDerivationBit == 0 && !c.DerivesNonHardened {
			return nil, core.ErrInvalidArgument
		}
	}

	return &Allocation{runtime: r, profiles: p, capabilities: c, codec: codec, descriptor: descriptor, prefix: prefix, now: now, serial: make(chan struct{}, 1)}, nil
}

// Committer supplies the authenticated final UOW, retaining the real session
// through commit. It must execute effect at most once and verify stored retries.
type Committer interface {
	CommitAddress(context.Context, func(ports.TxPorts) (model.Record, error)) (model.Record, error)
}

func (s *Allocation) DeriveAddress(ctx context.Context, q Request) (model.Record, error) {
	return s.deriveAddress(ctx, q, nil)
}
func (s *Allocation) DeriveAddressRecorded(ctx context.Context, q Request, commit Committer) (model.Record, error) {
	if commit == nil {
		return model.Record{}, core.ErrInvalidArgument
	}
	return s.deriveAddress(ctx, q, commit)
}
func (s *Allocation) deriveAddress(ctx context.Context, q Request, commit Committer) (out model.Record, err error) {
	defer func() {
		if err != nil {
			out = model.Record{}
			err = allocationError(err)
		}
	}()
	if ctx == nil {
		return out, core.ErrInvalidArgument
	}
	if s.capabilities.BackendID == wallet.MPCBackendID {
		if q.Lease != (secret.WalletUnlockLease{}) || q.Wallet.Validate() != nil || q.Selection.Validate() != nil || !q.OperationID.Valid() {
			return out, core.ErrInvalidArgument
		}
	} else if e := q.Validate(); e != nil {
		return out, e
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return out, ctx.Err()
	}
	profile, e := s.profiles.Resolve(ctx, q.Selection)
	if e != nil {
		return out, e
	}
	if profile == nil || profile.Descriptor() != s.descriptor || s.codec.Descriptor() != s.descriptor {
		return out, core.ErrScopeMismatch
	}
	// Before Begin: incompatible capabilities cannot trigger any Seed access.
	path0, _ := wallet.ParseDerivationPath(s.prefix.String() + "/0")
	if e = profile.CheckKeyCompatibility(ctx, s.capabilities, chain.DerivationRequest{Scheme: s.capabilities.DerivationScheme, Path: path0.String()}); e != nil {
		return out, e
	}
	session, e := s.runtime.BeginAddressDerivation(ctx, q.Wallet, q.Lease)
	if e != nil {
		return out, e
	}
	if session == nil {
		return out, core.ErrInvalidLease
	}
	defer session.Close()
	src := session.Source()
	scope := model.Scope{Wallet: q.Wallet, Selection: q.Selection, KeyRef: src.Root.KeyRef, RootIdentityHash: src.RootIdentityHash, BackendID: src.BackendID, Scheme: s.capabilities.DerivationScheme, Prefix: s.prefix}
	if scope.Validate() != nil || src.Root.Ref != q.Wallet || src.BackendID != s.capabilities.BackendID {
		return out, core.ErrScopeMismatch
	}
	var cursor model.Cursor
	var replay bool
	e = s.runtime.WithinTransaction(session.Context(), func(tx ports.TxPorts) error {
		if e := session.Check(tx); e != nil {
			return e
		}
		v, e := tx.Addresses().GetByOperation(tx.Context(), q.Wallet.InstanceID, q.OperationID)
		if e == nil {
			if v.Scope != scope {
				return core.ErrIdempotencyConflict
			}
			out = v
			replay = true
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		cursor, e = tx.Addresses().Cursor(tx.Context(), scope)
		return e
	})
	if e != nil {
		return out, e
	}
	if replay {
		if commit != nil {
			out, e = commit.CommitAddress(session.Context(), func(tx ports.TxPorts) (model.Record, error) {
				if e := session.Check(tx); e != nil {
					return model.Record{}, e
				}
				v, e := tx.Addresses().GetByOperation(tx.Context(), q.Wallet.InstanceID, q.OperationID)
				if e == nil && v.Scope != scope {
					return model.Record{}, core.ErrIdempotencyConflict
				}
				return v, e
			})
			if e != nil {
				return model.Record{}, e
			}
		}
		if e = session.Context().Err(); e != nil {
			return out, e
		}
		return out, nil
	}
	if cursor.Scope != scope || cursor.Validate() != nil {
		return out, core.ErrStorageFailure
	}
	if cursor.Next > uint64(wallet.MaxDerivationIndex) {
		return out, core.ErrInvalidTransition
	}
	path, e := scope.Path(uint32(cursor.Next))
	if e != nil {
		return out, e
	}
	if e = profile.CheckKeyCompatibility(session.Context(), s.capabilities, chain.DerivationRequest{Scheme: scope.Scheme, Path: path.String()}); e != nil {
		return out, e
	}
	public, e := session.DerivePublic(path)
	if e != nil {
		return out, e
	}
	if public.Validate() != nil || public.Root != src.Root || public.Path != path {
		return out, core.ErrKeyDerivation
	}
	normalized, e := s.codec.EncodeAddress(session.Context(), s.capabilities.Signing.Curve, s.capabilities.Signing.PublicKeyEncoding, public.PublicKey[:])
	if e != nil {
		return out, e
	}
	// Deterministic non-secret ID avoids a second generated identity on retries.
	id := sha256.Sum256([]byte("walletd/address-id/v1\x00" + string(q.Wallet.InstanceID) + "\x00" + string(q.OperationID)))
	out = model.Record{ConfigID: src.ConfigID, Ref: model.Ref{Wallet: q.Wallet, AddressID: "addr-" + hex.EncodeToString(id[:])}, OperationID: q.OperationID, Scope: scope, Index: uint32(cursor.Next), Path: path, PublicKey: public.PublicKey, NormalizedAddress: normalized, State: model.StateAllocated, Version: 1, CreatedAt: s.now().UTC()}
	if out.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	effect := func(tx ports.TxPorts) error {
		if e := session.Check(tx); e != nil {
			return e
		}
		v, e := tx.Addresses().GetByOperation(tx.Context(), q.Wallet.InstanceID, q.OperationID)
		if e == nil {
			if v.Scope != scope {
				return core.ErrIdempotencyConflict
			}
			out = v
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if e = tx.Addresses().Create(tx.Context(), cursor, out); e != nil {
			return e
		}
		return session.Check(tx)
	}
	if commit == nil {
		e = s.runtime.WithinTransaction(session.Context(), effect)
	} else {
		out, e = commit.CommitAddress(session.Context(), func(tx ports.TxPorts) (model.Record, error) { e := effect(tx); return out, e })
	}

	if e != nil {
		return out, e
	}
	if e = session.Context().Err(); e != nil {
		return out, e
	}
	return out, nil
}

// Trusted public reads; transport authentication/authorization must precede them.
func (s *Allocation) GetAddress(ctx context.Context, ref model.Ref) (out model.Record, err error) {
	if ctx == nil || ref.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	err = s.runtime.WithinTransaction(ctx, func(tx ports.TxPorts) error { var e error; out, e = tx.Addresses().Get(tx.Context(), ref); return e })
	if err != nil {
		return model.Record{}, allocationError(err)
	}
	return out, nil
}
func (s *Allocation) ListAddresses(ctx context.Context, ref core.WalletRef, page storage.PageRequest) (out []model.Record, err error) {
	if ctx == nil || ref.Validate() != nil || page.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	err = s.runtime.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		var e error
		out, e = tx.Addresses().List(tx.Context(), ref, page)
		return e
	})
	if err != nil {
		return nil, allocationError(err)
	}
	return out, nil
}
func allocationError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var code core.ErrorCode
	if errors.As(err, &code) && code.Valid() {
		return code
	}
	var secret core.SecretErrorCode
	if errors.As(err, &secret) && secret.Valid() {
		return secret
	}
	return core.ErrStorageFailure
}
