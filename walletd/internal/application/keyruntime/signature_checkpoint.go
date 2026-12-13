package keyruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// SignatureVault stores the verified signature and assembled Type-2 bytes in a
// single WDK envelope. Version one contains only the signature checkpoint.
type SignatureVault struct {
	Keys        *KeyRuntime
	Store       storage.UnitOfWork
	Cipher      crypto.EnvelopeCipher
	Environment string
	Assemble    func(context.Context, evm.TransactionPlan, signing.SignatureCheckpoint) (evm.SignedPayload, error)
}

func (v *SignatureVault) payload(ctx context.Context, c signing.SignatureCheckpoint) (evm.SignedPayload, error) {
	var plan evm.TransactionPlan
	err := v.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		p, h, e := storage.LocalSignPlan(tx.Context(), tx, job.JobRef{Wallet: c.Wallet, Environment: v.Environment, RequestID: c.RequestID})
		if e != nil {
			return e
		}
		if h != c.PlanHash {
			return core.ErrSigningInputMismatch
		}
		plan = p
		return nil
	})
	if err != nil {
		return evm.SignedPayload{}, err
	}
	return v.Assemble(ctx, plan, c)
}
func signatureLogicalKey(c signing.SignatureCheckpoint, configID string) string {
	h := sha256.New()
	h.Write([]byte("agent-wallet/mpc-signature-ref/v1\x00"))
	h.Write([]byte(c.Wallet.InstanceID))
	h.Write([]byte{0})
	h.Write([]byte(c.Wallet.WalletID))
	h.Write([]byte{0})
	h.Write([]byte(c.RequestID))
	h.Write([]byte{0})
	h.Write([]byte(c.SessionID))
	h.Write(c.PlanHash[:])
	h.Write([]byte(configID))
	return "sig-" + hex.EncodeToString(h.Sum(nil))
}

func signaturePlaintext(c signing.SignatureCheckpoint) []byte {
	out := make([]byte, 1+len(c.PublicKey)+len(c.Signature)+len(c.SigningDigest)+len(c.PlanHash))
	out[0] = 1
	copy(out[1:], c.PublicKey[:])
	copy(out[1+len(c.PublicKey):], c.Signature[:])
	copy(out[1+len(c.PublicKey)+len(c.Signature):], c.SigningDigest[:])
	copy(out[1+len(c.PublicKey)+len(c.Signature)+len(c.SigningDigest):], c.PlanHash[:])
	return out
}

func parseSignaturePlaintext(raw []byte, ref core.WalletRef, request, session string) (signing.SignatureCheckpoint, error) {
	var out signing.SignatureCheckpoint
	if len(raw) != 1+33+65+32+32 || raw[0] != 1 {
		return out, core.ErrSignatureInvalid
	}
	out.Wallet, out.RequestID, out.SessionID = ref, request, session
	copy(out.PublicKey[:], raw[1:34])
	copy(out.Signature[:], raw[34:99])
	copy(out.SigningDigest[:], raw[99:131])
	copy(out.PlanHash[:], raw[131:])
	if out.Validate() != nil {
		return signing.SignatureCheckpoint{}, core.ErrSignatureInvalid
	}
	return out, nil
}

func signatureAAD(c signing.SignatureCheckpoint, logical, keyRef string, version secret.DataKeyVersion) secret.SecretAAD {
	return secret.SecretAAD{Secret: secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: c.Wallet.InstanceID, WalletID: c.Wallet.WalletID}, Type: secret.SecretRawTransaction, LogicalKey: logical}, Environment: "", NodeRole: core.RoleLocal, KeyRef: keyRef, DataKeyVersion: version, EnvelopeVersion: secret.EnvelopeV1}
}

func (v *SignatureVault) Seal(c context.Context, s signing.SignatureCheckpoint, key, id string) error {
	return v.persist(c, s, key, id, nil)
}
func (v *SignatureVault) Restore(c context.Context, s signing.SignatureCheckpoint, key, id string, guard func(context.Context, storage.TxPorts) error) error {
	if guard == nil {
		return core.ErrAuthorizationDenied
	}
	return v.persist(c, s, key, id, guard)
}
func (v *SignatureVault) persist(ctx context.Context, c signing.SignatureCheckpoint, keyRef, configID string, guard func(context.Context, storage.TxPorts) error) error {
	keys, store, cipher, environment := v.Keys, v.Store, v.Cipher, v.Environment
	if keys == nil || store == nil || cipher == nil || c.Validate() != nil || !core.ValidToken(keyRef, core.MaxIdentifierBytes) || len(configID) != 64 {
		return core.ErrInvalidArgument
	}
	var config [32]byte
	if _, e := hex.Decode(config[:], []byte(configID)); e != nil {
		return core.ErrScopeMismatch
	}
	logical := signatureLogicalKey(c, configID)
	payload, e := v.payload(ctx, c)
	if e != nil {
		return e
	}
	raw, e := payload.RawSignedBytes()
	if e != nil {
		return e
	}
	defer clear(raw)
	prefix := signaturePlaintext(c)
	plain := make([]byte, len(prefix)+len(raw))
	copy(plain, prefix)
	plain[0] = 2
	copy(plain[len(prefix):], raw)
	clear(prefix)
	defer clear(plain)
	sum := sha256.Sum256(plain)
	handle, e := keys.OpenMPCConfigKey(ctx, c.Wallet, config)
	if e != nil {
		return e
	}
	defer handle.Destroy()
	probe, e := handle.Derive(secret.PurposeRawTransaction)
	probe.Destroy()
	<-probe.Cleared()
	if e != nil {
		return e
	}
	secretPlain, e := secret.NewSecretBytes(plain)
	clear(plain)
	if e != nil {
		return e
	}
	defer func() { secretPlain.Destroy(); <-secretPlain.Cleared() }()
	aad := signatureAAD(c, logical, keyRef, handle.KeyVersion())
	aad.Environment = environment
	envelope, e := cipher.Encrypt(ctx, secretPlain, aad, handle)
	if e != nil {
		return e
	}
	commitment := signing.SignatureCommitment{Wallet: c.Wallet, RequestID: c.RequestID, SessionID: c.SessionID, PlanHash: c.PlanHash, SignatureHash: sum, LogicalKey: logical}
	return store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		call := tx.Context()
		if guard != nil {
			if e := guard(call, tx); e != nil {
				return e
			}
		}
		session, e := tx.MPCSessions().Get(call, c.SessionID)
		if e != nil {
			return e
		}
		if session.Record.Descriptor.Scope.SessionID != c.SessionID || session.Record.Descriptor.Scope.KeyRef != keyRef || session.Record.Descriptor.Scope.Operation.ActiveConfigID != configID {
			return core.ErrScopeMismatch
		}
		old, e := tx.MPCSessions().Commitment(call, c.Wallet, c.RequestID)
		if e == nil {
			if old == commitment {
				return nil
			}
			return core.ErrIdempotencyConflict
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if session.Record.State != m.Running && !(guard != nil && session.Record.State == m.Unknown) {
			return core.ErrInvalidTransition
		}
		if _, e = tx.Secrets().Put(call, aad.Secret, nil, envelope); e != nil {
			return e
		}
		if guard != nil {
			return tx.MPCSessions().PutRecoveredCommitment(call, commitment)
		}
		return tx.MPCSessions().PutCommitment(call, commitment)
	})
}

func (v *SignatureVault) Open(ctx context.Context, ref core.WalletRef, request string) (signing.SignatureCheckpoint, error) {
	c, _, err := v.OpenPayload(ctx, ref, request)
	return c, err
}
func (v *SignatureVault) OpenPayload(ctx context.Context, ref core.WalletRef, request string) (out signing.SignatureCheckpoint, payload evm.SignedPayload, err error) {
	keys, store, cipher, environment := v.Keys, v.Store, v.Cipher, v.Environment
	if keys == nil || store == nil || cipher == nil {
		return out, payload, core.ErrInvalidArgument
	}
	var commitment signing.SignatureCommitment
	var keyRef, configID string
	var currentConfig [32]byte
	e := store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		commitment, e = tx.MPCSessions().Commitment(tx.Context(), ref, request)
		if e != nil {
			return e
		}
		session, e := tx.MPCSessions().Get(tx.Context(), commitment.SessionID)
		if e != nil {
			return e
		}
		keyRef = session.Record.Descriptor.Scope.KeyRef
		configID = session.Record.Descriptor.Scope.Operation.ActiveConfigID
		active, mat, e := tx.MPCConfigs().ActiveSource(tx.Context(), ref)
		if e != nil {
			return e
		}
		prepared, _, e := storage.LocalSignPlan(tx.Context(), tx, job.JobRef{Wallet: ref, Environment: environment, RequestID: request})
		if e != nil {
			return e
		}
		if active.Descriptor.Scope.KeyRef != keyRef || prepared.Header().Binding.RootIdentityHash != mat.Public.RootIdentityHash() {
			return core.ErrScopeMismatch
		}
		currentConfig = mat.Config
		return nil
	})
	if e != nil {
		return out, payload, e
	}
	var config [32]byte
	if _, e = hex.Decode(config[:], []byte(configID)); e != nil {
		return out, payload, core.ErrStorageFailure
	}
	probe := signing.SignatureCheckpoint{Wallet: ref, RequestID: request, SessionID: commitment.SessionID, PlanHash: commitment.PlanHash}
	if signatureLogicalKey(probe, configID) != commitment.LogicalKey {
		return out, payload, core.ErrStorageFailure
	}
	handle, e := keys.OpenMPCConfigKey(ctx, ref, currentConfig)
	if e != nil {
		return out, payload, e
	}
	defer handle.Destroy()
	rawKey, e := handle.Derive(secret.PurposeRawTransaction)
	rawKey.Destroy()
	<-rawKey.Cleared()
	if e != nil {
		return out, payload, e
	}
	var envelope secret.EncryptedSecretEnvelope
	e = store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		aad := signatureAAD(probe, commitment.LogicalKey, keyRef, handle.KeyVersion())
		aad.Environment = environment
		got, _, e := tx.Secrets().Get(tx.Context(), aad.Secret)
		if e != nil {
			return e
		}
		envelope = got.Clone()
		return nil
	})
	if e != nil {
		return out, payload, e
	}
	aad := signatureAAD(probe, commitment.LogicalKey, keyRef, handle.KeyVersion())
	aad.Environment = environment
	plain, e := cipher.Decrypt(ctx, envelope, aad, handle)
	if e != nil {
		return out, payload, e
	}
	defer func() { plain.Destroy(); <-plain.Cleared() }()
	var raw []byte
	e = plain.Use(func(b []byte) error {
		sum := sha256.Sum256(b)
		if sum != commitment.SignatureHash {
			return core.ErrStorageFailure
		}
		raw = append([]byte(nil), b...)
		return nil
	})
	if e != nil {
		return out, payload, e
	}
	defer clear(raw)
	const prefixSize = 1 + 33 + 65 + 32 + 32
	if len(raw) < prefixSize {
		return out, payload, core.ErrStorageFailure
	}
	version := raw[0]
	if version != 1 && version != 2 || version == 1 && len(raw) != prefixSize {
		return out, payload, core.ErrStorageFailure
	}
	raw[0] = 1
	c, e := parseSignaturePlaintext(raw[:prefixSize], ref, request, commitment.SessionID)
	if e != nil {
		return out, payload, e
	}
	if c.PlanHash != commitment.PlanHash {
		return out, payload, core.ErrStorageFailure
	}
	verified, e := v.payload(ctx, c)
	if e != nil {
		return out, payload, e
	}
	if version == 2 {
		wire, e := verified.RawSignedBytes()
		if e != nil {
			return out, payload, e
		}
		defer clear(wire)
		if !bytes.Equal(wire, raw[prefixSize:]) {
			return out, payload, core.ErrStorageFailure
		}
	}
	return c, verified, nil
}
