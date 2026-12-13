package wallet

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	"sync"
	"time"
)

// Internal staging coordinator. Bootstrap supplies fixed crypto adapters and
// the SAME instance runtime/store. This is not an Owner authentication bypass:
// no API/command handler is registered until the lifecycle workflow is ready.
type LocalHDCandidates struct {
	store     storageports.UnitOfWork
	runtime   CreationRuntime
	generator walletports.MnemonicGenerator
	importer  walletports.MnemonicMaterialImporter
	roots     walletports.LocalHDRootDeriver
	gate      sync.Mutex
	now       func() time.Time
}

var _ walletports.LocalHDCandidateService = (*LocalHDCandidates)(nil)

func NewLocalHDCandidates(runtime CreationRuntime, generator walletports.MnemonicGenerator, importer walletports.MnemonicMaterialImporter, roots walletports.LocalHDRootDeriver) (*LocalHDCandidates, error) {
	if runtime == nil || generator == nil || importer == nil || roots == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &LocalHDCandidates{store: runtime, runtime: runtime, generator: generator, importer: importer, roots: roots, now: time.Now}, nil
}

func (s *LocalHDCandidates) Create(ctx context.Context, q walletmodel.LocalHDCandidateRequest) (walletmodel.LocalHDCandidate, error) {
	return s.stage(ctx, q, walletmodel.LocalHDGenerate, secretmodel.SecretBytes{}, nil)
}

func (s *LocalHDCandidates) ImportMnemonic(ctx context.Context, q walletmodel.LocalHDCandidateRequest, words secretmodel.SecretBytes, phrase *secretmodel.SecretBytes) (walletmodel.LocalHDCandidate, error) {
	return s.stage(ctx, q, walletmodel.LocalHDImport, words, phrase)
}

func creationOperation(id domaincore.InstanceID, creation domaincore.OperationID) domaincore.OperationRef {
	return domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: id}, OperationID: creation}
}

// Inspect checks the complete durable checkpoint in one snapshot. Incomplete
// reservations are public recovery evidence, not permission to regenerate.
func (s *LocalHDCandidates) Inspect(ctx context.Context, id domaincore.InstanceID, creation domaincore.OperationID) (result walletmodel.LocalHDCandidate, err error) {
	defer func() {
		err = creationError(err)
		if err != nil {
			result = walletmodel.LocalHDCandidate{}
		}
	}()
	if s == nil || s.store == nil || ctx == nil || !id.Valid() || !creation.Valid() {
		return result, domaincore.ErrInvalidArgument
	}
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		result, e = readHDCandidate(tx.Context(), tx, id, creation)
		return e
	})
	return result, err
}

func readHDCandidate(ctx context.Context, tx storageports.TxPorts, id domaincore.InstanceID, creation domaincore.OperationID) (walletmodel.LocalHDCandidate, error) {
	var result walletmodel.LocalHDCandidate
	r, e := tx.LocalHD().GetReservation(ctx, id, creation)
	if e != nil {
		return result, e
	}
	op, e := tx.Operations().Get(ctx, creationOperation(id, creation))
	if e != nil {
		return result, e
	}
	if op.Kind != domaincore.OperationWalletCreate || !op.CreatedAt.Equal(r.CreatedAt) {
		return result, domaincore.ErrStorageFailure
	}
	result.Creation = r
	result.OperationState = op.State
	if op.State != domaincore.OperationRunning && op.State != domaincore.OperationSucceeded && op.State != domaincore.OperationFailed {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrStorageFailure
	}
	wallet, e := tx.Wallets().Get(ctx, r.Binding.Ref)
	if errors.Is(e, domaincore.ErrNotFound) && op.State != domaincore.OperationSucceeded {
		return result, nil
	}
	if e != nil {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrStorageFailure
	}
	if op.State == domaincore.OperationFailed {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrStorageFailure
	}
	if op.State == domaincore.OperationSucceeded && wallet.State != domaincore.WalletActive && wallet.State != domaincore.WalletLocked && wallet.State != domaincore.WalletArchived {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrStorageFailure
	}
	root, e := tx.LocalHD().GetRoot(ctx, r.Binding.Ref)
	if e != nil {
		return walletmodel.LocalHDCandidate{}, hdCheckpointError(e)
	}
	if root.Creation != r {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrStorageFailure
	}
	parent, e := tx.Instances().Get(ctx, id)
	if e != nil {
		return walletmodel.LocalHDCandidate{}, hdCheckpointError(e)
	}
	wrapper, version, e := tx.WalletKeys().Get(ctx, r.Binding.Ref)
	if e != nil {
		return walletmodel.LocalHDCandidate{}, hdCheckpointError(e)
	}
	if wallet.Ref != r.Binding.Ref || wallet.ValidateForInstance(parent) != nil || wallet.Mode != domaincore.WalletLocalHD || wallet.State == domaincore.WalletCreatePending || wrapper.ValidateContext(parent) != nil || (version == 0 || uint64(version) > domaincore.MaxVersion) || wrapper.Ref != wallet.Ref || wrapper.DataKeyVersion != root.DataKeyVersion {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrStorageFailure
	}
	for _, t := range []secretmodel.SecretType{secretmodel.SecretSeed, secretmodel.SecretMnemonic, secretmodel.SecretBIP39Passphrase} {
		if t == secretmodel.SecretBIP39Passphrase && !root.HasPassphrase {
			continue
		}
		aad, e := root.AAD(parent, t)
		if e != nil {
			return walletmodel.LocalHDCandidate{}, hdCheckpointError(e)
		}
		blob, _, e := tx.Secrets().Get(ctx, aad.Secret)
		if e != nil {
			return walletmodel.LocalHDCandidate{}, hdCheckpointError(e)
		}
		encoded, e := secretmodel.BuildWalletSecretAAD(aad)
		if e != nil {
			return walletmodel.LocalHDCandidate{}, hdCheckpointError(e)
		}
		hash, e := encoded.Hash()
		if e != nil || blob.AADHash != hash || blob.DataKeyVersion != root.DataKeyVersion || blob.Purpose != t.Purpose() {
			return walletmodel.LocalHDCandidate{}, domaincore.ErrStorageFailure
		}
	}
	result.Root = root
	result.Wallet = wallet
	return result, nil
}

func hdCheckpointError(err error) error {
	if errors.Is(err, domaincore.ErrNotFound) {
		return domaincore.ErrStorageFailure
	}
	return err
}

func (s *LocalHDCandidates) claim(ctx context.Context, q walletmodel.LocalHDCandidateRequest, kind walletmodel.LocalHDCreationKind, parent storagemodel.InstanceMetadata, session CreationSession) (r walletmodel.LocalHDCreation, fresh bool, err error) {
	// IDs are public reservations, not secret material. Never chosen by callers.
	wallet, e := session.NewID()
	if e != nil {
		return r, false, e
	}
	key, e := session.NewID()
	if e != nil {
		return r, false, e
	}
	r = walletmodel.LocalHDCreation{Binding: walletmodel.RootKeyBinding{Ref: domaincore.WalletRef{InstanceID: q.InstanceID, WalletID: domaincore.WalletID(wallet)}, KeyRef: key}, CreationID: q.CreationID, Kind: kind, CreatedAt: s.now().UTC()}
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		current, e := tx.Instances().Get(tx.Context(), q.InstanceID)
		if e != nil {
			return e
		}
		if current != parent {
			return domaincore.ErrVersionConflict
		}
		_, e = tx.LocalHD().GetReservation(tx.Context(), q.InstanceID, q.CreationID)
		if e == nil {
			return domaincore.ErrAlreadyExists
		}
		if !errors.Is(e, domaincore.ErrNotFound) {
			return e
		}
		op := storagemodel.OperationRecord{Ref: creationOperation(q.InstanceID, q.CreationID), Kind: domaincore.OperationWalletCreate, State: domaincore.OperationPending, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: r.CreatedAt, UpdatedAt: r.CreatedAt}}
		if e = tx.Operations().Create(tx.Context(), op); e != nil {
			return e
		}
		op.State = domaincore.OperationRunning
		op.Version++
		if e = tx.Operations().CompareAndSet(tx.Context(), 1, op); e != nil {
			return e
		}
		return tx.LocalHD().CreateReservation(tx.Context(), r)
	})
	if err != nil {
		return walletmodel.LocalHDCreation{}, false, err
	}
	return r, true, nil
}

func (s *LocalHDCandidates) stage(ctx context.Context, q walletmodel.LocalHDCandidateRequest, kind walletmodel.LocalHDCreationKind, words secretmodel.SecretBytes, phrase *secretmodel.SecretBytes) (result walletmodel.LocalHDCandidate, err error) {
	defer func() {
		err = creationError(err)
		if err != nil {
			result = walletmodel.LocalHDCandidate{}
		}
	}()
	if s == nil || ctx == nil || s.runtime == nil || s.store == nil || s.generator == nil || s.importer == nil || s.roots == nil || s.now == nil || q.Validate() != nil {
		return result, domaincore.ErrInvalidArgument
	}
	if !s.gate.TryLock() {
		return result, domaincore.ErrTransactionInUse
	}
	defer s.gate.Unlock()
	session, e := s.runtime.BeginCreation(ctx, q)
	if e != nil {
		return result, e
	}
	defer session.Close()
	ctx = session.Context()
	parent := session.Parent()

	// Import validation happens even on a replay, so a different mnemonic or
	// passphrase cannot reuse an existing successful creation ID silently.
	var material walletmodel.ImportedMnemonicMaterial
	defer func() { drainMnemonicMaterial(material) }()
	var identity walletmodel.LocalHDRootIdentity
	if kind == walletmodel.LocalHDImport {
		material, err = s.importer.Import(ctx, words, phrase)
		if err != nil {
			return result, err
		}
		identity, err = s.roots.RootIdentity(ctx, material.Seed)
		if err != nil {
			return result, err
		}
	}
	existing, e := s.Inspect(ctx, q.InstanceID, q.CreationID)
	if e == nil {
		return s.replay(ctx, kind, identity, existing, session)
	}
	if !errors.Is(e, domaincore.ErrNotFound) {
		return result, e
	}
	creation, fresh, e := s.claim(ctx, q, kind, parent, session)
	if e != nil {
		return result, e
	}
	if !fresh {
		return result, domaincore.ErrWalletCreationUncertain
	}
	// Only this call owns the newly committed claim. A later call must never
	// regenerate even when the process died before secret persistence.
	defer func() {
		if err != nil && !errors.Is(err, domaincore.ErrCommitUnknown) {
			if e := s.failCreation(creation); e != nil {
				err = e
			}
		}
	}()
	if kind == walletmodel.LocalHDGenerate {
		generated, e := s.generator.Generate(ctx)
		material = walletmodel.ImportedMnemonicMaterial{Encoding: generated.Encoding, Entropy: generated.Entropy, Mnemonic: generated.Mnemonic, Seed: generated.Seed}
		if e != nil {
			return result, e
		}
		identity, err = s.roots.RootIdentity(ctx, material.Seed)
		if err != nil {
			return result, err
		}
	}
	if material.Encoding.Validate() != nil || (material.Entropy.Len() != 16 && material.Entropy.Len() != 32) || kind == walletmodel.LocalHDGenerate && material.Entropy.Len() != walletmodel.BIP39NewWalletEntropyBytes || material.Seed.Len() != walletmodel.BIP39SeedBytes || identity.Validate() != nil {
		return result, domaincore.ErrInvalidMnemonic
	}
	if material.Passphrase != nil && material.Passphrase.Len() == 0 {
		return result, domaincore.ErrInvalidBIP39Passphrase
	}
	root := walletmodel.LocalHDRootRecord{Creation: creation, BackendID: walletmodel.LocalHDBackendID, Root: identity, Encoding: material.Encoding, HasPassphrase: material.Passphrase != nil, DataKeyVersion: 1}
	// Early check saves KDF work; the final UNIQUE constraint is authoritative.
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		_, e := tx.LocalHD().FindRoot(tx.Context(), q.InstanceID, identity)
		if e == nil {
			return domaincore.ErrDuplicateRootKey
		}
		if errors.Is(e, domaincore.ErrNotFound) {
			return nil
		}
		return e
	})
	if err != nil {
		return result, err
	}
	envelope, blobs, e := session.Encrypt(root, material)
	if e != nil {
		return result, e
	}
	drainMnemonicMaterial(material)
	if e = session.CheckActive(); e != nil {
		return result, e
	}
	err = s.persist(ctx, parent, root, envelope, blobs, session)
	if err != nil {
		return result, err
	}
	// Commit is known successful. Do not turn a concurrent seal/cancel AFTER
	// commit into a claimed rollback. This result contains public metadata only.
	return walletmodel.LocalHDCandidate{Creation: creation, OperationState: domaincore.OperationRunning, Root: root, Wallet: stagedHDWallet(root)}, nil
}

func (s *LocalHDCandidates) replay(ctx context.Context, kind walletmodel.LocalHDCreationKind, identity walletmodel.LocalHDRootIdentity, v walletmodel.LocalHDCandidate, session CreationSession) (walletmodel.LocalHDCandidate, error) {
	if v.Creation.Kind != kind {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrIdempotencyConflict
	}
	if v.OperationState == domaincore.OperationFailed {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrInvalidTransition
	}
	if v.Root.Validate() != nil {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrWalletCreationUncertain
	}
	if kind == walletmodel.LocalHDImport && v.Root.Root != identity {
		return walletmodel.LocalHDCandidate{}, domaincore.ErrIdempotencyConflict
	}
	if err := session.AuthenticateExisting(v); err != nil {
		return walletmodel.LocalHDCandidate{}, err
	}
	return v, nil
}

// Clear failures retain only a failed public operation/reservation. There was
// no committed wallet/WDK/root/blob to delete. Unknown commits are NEVER failed.
func (s *LocalHDCandidates) failCreation(c walletmodel.LocalHDCreation) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		v, e := readHDCandidate(tx.Context(), tx, c.Binding.Ref.InstanceID, c.CreationID)
		if e != nil {
			return e
		}
		if v.Creation != c || v.OperationState != domaincore.OperationRunning || v.Root.Validate() == nil {
			return domaincore.ErrWalletCreationUncertain
		}
		op, e := tx.Operations().Get(tx.Context(), creationOperation(c.Binding.Ref.InstanceID, c.CreationID))
		if e != nil {
			return e
		}
		next := op
		next.Version++
		next.State = domaincore.OperationFailed
		next.ErrorCode = domaincore.ErrStorageFailure
		next.UpdatedAt = s.operationTime(op)
		return tx.Operations().CompareAndSet(tx.Context(), op.Version, next)
	})
}

func (s *LocalHDCandidates) operationTime(op storagemodel.OperationRecord) time.Time {
	now := s.now().UTC()
	if now.Before(op.UpdatedAt) {
		return op.UpdatedAt
	}
	return now
}

func stagedHDWallet(root walletmodel.LocalHDRootRecord) storagemodel.WalletMetadata {
	at := root.Creation.CreatedAt
	return storagemodel.WalletMetadata{Ref: root.Creation.Binding.Ref, Mode: domaincore.WalletLocalHD, State: domaincore.WalletMaterialStaged, RecordVersion: domaincore.RecordVersion{Version: 2, CreatedAt: at, UpdatedAt: at}}
}

func (s *LocalHDCandidates) persist(ctx context.Context, parent storagemodel.InstanceMetadata, root walletmodel.LocalHDRootRecord, wrapper secretmodel.WalletKeyEnvelope, blobs []EncryptedMaterial, session CreationSession) error {
	return s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if e := session.Check(tx); e != nil {
			return e
		}
		if e := tx.LocalHD().CheckRootCoverage(tx.Context(), parent.ID); e != nil {
			return e
		}
		current, e := tx.Instances().Get(tx.Context(), parent.ID)
		if e != nil {
			return e
		}
		if current != parent {
			return domaincore.ErrVersionConflict
		}
		creation := root.Creation
		v, e := readHDCandidate(tx.Context(), tx, parent.ID, creation.CreationID)
		if e != nil {
			return e
		}
		if v.Creation != creation || v.OperationState != domaincore.OperationRunning {
			return domaincore.ErrVersionConflict
		}
		wallet := stagedHDWallet(root)
		wallet.State = domaincore.WalletCreatePending
		wallet.Version = 1
		if e = tx.Wallets().Create(tx.Context(), wallet); e != nil {
			return e
		}
		version, e := tx.WalletKeys().Put(tx.Context(), wallet.Ref, nil, wrapper)
		if e != nil {
			return e
		}
		if version != 1 {
			return domaincore.ErrStorageFailure
		}
		for _, blob := range blobs {
			version, e = tx.Secrets().Put(tx.Context(), blob.AAD.Secret, nil, blob.Envelope)
			if e != nil {
				return e
			}
			if version != 1 {
				return domaincore.ErrStorageFailure
			}
		}
		wallet = stagedHDWallet(root)
		if e = tx.Wallets().CompareAndSet(tx.Context(), 1, wallet); e != nil {
			return e
		}
		if e = tx.LocalHD().CreateRoot(tx.Context(), root); e != nil {
			if errors.Is(e, domaincore.ErrAlreadyExists) {
				return domaincore.ErrDuplicateRootKey
			}
			return e
		}
		op, e := tx.Operations().Get(tx.Context(), creationOperation(parent.ID, creation.CreationID))
		if e != nil {
			return e
		}
		next := op
		next.Version++
		// Material staging is a checkpoint, not successful wallet activation.
		next.State = domaincore.OperationRunning
		next.UpdatedAt = s.operationTime(op)
		if e = tx.Operations().CompareAndSet(tx.Context(), op.Version, next); e != nil {
			return e
		}
		_, e = readHDCandidate(tx.Context(), tx, parent.ID, creation.CreationID)
		return e
	})
}
