//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func identityInitializer(t *testing.T, store storageports.UnitOfWork, fast bool) *InstanceIdentityInitialization {
	t.Helper()
	c, err := canonicalcbor.New()
	expect(t, err, nil)
	sig, err := identity.New(c)
	expect(t, err, nil)
	s, err := NewInstanceIdentityInitializer(store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, envelopecipher.XChaCha20Poly1305{}, c, c, sig)
	expect(t, err, nil)
	if fast {
		p, protector := fastInitializer(t, store)
		s.prepare = p
		s.protectors = registryStub{protector}
	}
	return s
}

func identityInitRequest(t *testing.T, s *InstanceIdentityInitialization) identitymodel.InstanceIdentityInitRequest {
	t.Helper()
	base := initRequest(t)
	req := identitymodel.InstanceIdentityInitRequest{Intent: identitymodel.InstanceInitIntent{InstanceInitParameters: base.InstanceInitParameters, OperationID: base.OperationID}, Password: base.Password}
	signInit(t, s, &req, 51)
	return req
}

// Owner private material exists only in this independent test client.
func signInit(t *testing.T, s *InstanceIdentityInitialization, req *identitymodel.InstanceIdentityInitRequest, marker byte) {
	t.Helper()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{marker}, 32))
	defer clear(private)
	req.Intent.OwnerPublicKey = identitymodel.IdentityPublicKey(private[32:])
	body, err := s.intentCodec.HashInstanceInitIntent(req.Intent)
	expect(t, err, nil)
	id, err := s.signatures.KeyID(req.Intent.OwnerPublicKey)
	expect(t, err, nil)
	now := s.now().UTC()
	req.Authorization.Message = identitymodel.OwnerCommand{Header: identitymodel.MessageHeader{APIVersion: 1, Domain: identitymodel.DomainOwnerCommand, Environment: req.Intent.Environment, Resource: identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: req.Intent.InstanceID}, Algorithm: identitymodel.AlgorithmEd25519, KeyID: id, CredentialVersion: 1, BodyType: identitymodel.BodyInstanceInit, BodyHash: body}, MessageID: "init-owner-proof", Request: identitymodel.RequestBinding{RequestID: string(req.Intent.OperationID), IdempotencyKey: identitymodel.InstanceInitIdentityKey}, CommandSequence: 1, IssuedAt: identitymodel.MessageTime(now.UnixMilli()), Expiry: identitymodel.MessageTime(now.Add(10 * time.Minute).UnixMilli())}
	resignInit(t, s, req, private)
}

func resignInit(t *testing.T, s *InstanceIdentityInitialization, req *identitymodel.InstanceIdentityInitRequest, private ed25519.PrivateKey) {
	t.Helper()
	hash, err := s.codec.HashOwnerCommand(req.Authorization.Message)
	expect(t, err, nil)
	req.Authorization.Signature = identitymodel.MessageSignature(ed25519.Sign(private, hash[:]))
}

func expectIdentityFailure(t *testing.T, result identitymodel.InstanceIdentityInitResult, err error) {
	t.Helper()
	if err == nil || result != (identitymodel.InstanceIdentityInitResult{}) {
		t.Fatal("failure exposed identity or succeeded")
	}
	if strings.Contains(err.Error(), "CANARY") {
		t.Fatal("raw error escaped")
	}
}

func TestIdentityInitializationRealRoundTripAndRestart(t *testing.T) {
	for _, role := range []domaincore.NodeRole{domaincore.RoleLocal, domaincore.RolePolicy} {
		t.Run(string(role), func(t *testing.T) {
			store, opts := emptyInitStore(t)
			s := identityInitializer(t, store, false)
			req := identityInitRequest(t, s)
			req.Intent.NodeRole = role
			signInit(t, s, &req, 51)
			// Exercise the existing checkpoint, then forbid regenerating IDK.
			_, err := s.prepare.Prepare(context.Background(), identitymodel.InstanceInitRequest{InstanceInitParameters: req.Intent.InstanceInitParameters, OperationID: req.Intent.OperationID, Password: req.Password})
			expect(t, err, nil)
			keyStage, err := readInitialization(t, store)
			expect(t, err, nil)
			s.prepare.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("regenerated prepared IDK"); return 0, nil })
			var secretBuffers [][]byte
			s.entropy = entropyFunc(func(raw []byte) (int, error) {
				secretBuffers = append(secretBuffers, raw)
				return (entropy.System{}).Read(raw)
			})
			runtime, err := NewKeyRuntime(store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
			expect(t, err, nil)
			defer closeRuntime(t, runtime)
			result, err := s.Initialize(context.Background(), req)
			expect(t, err, nil)
			if result.Progress.InstanceState != domaincore.InstanceInitialized || result.Progress.OperationState != domaincore.OperationSucceeded || result.Progress.OperationID != req.Intent.OperationID || result.OwnerPublicKey != req.Intent.OwnerPublicKey {
				t.Fatal("wrong initialization result")
			}
			if len(secretBuffers) != 2 {
				t.Fatal("identity seeds not independent draws")
			}
			for _, b := range secretBuffers {
				if !bytes.Equal(b, make([]byte, 32)) {
					t.Fatal("entropy scratch survived")
				}
			}
			// Initialization must not populate the runtime's cache or issue a lease.
			_, err = runtime.Instances().Open(context.Background(), testInstance, secretmodel.InstanceUnlockLease{InstanceID: testInstance, Token: [32]byte{1}})
			if err == nil {
				t.Fatal("initialization unsealed runtime")
			}
			snapshot, err := s.read(context.Background(), testInstance)
			expect(t, err, nil)
			if wrapperFingerprint(snapshot.progress.envelope.WrappedIDK, 1) != wrapperFingerprint(keyStage.envelope.WrappedIDK, 1) || snapshot.progress.keyVersion != 1 {
				t.Fatal("IDK wrapper changed")
			}
			key, err := (password.PasswordProtector{}).UnwrapKey(context.Background(), snapshot.progress.envelope.WrappedIDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: wrapContext(snapshot.progress.parent, 1, secretmodel.ProtectorPassword)})
			expect(t, err, nil)
			defer key.Destroy()
			h := s.initHandle(context.Background(), snapshot.progress, key)
			defer h.Destroy()
			var plaintext []secretmodel.SecretBytes
			for i, ref := range []secretmodel.SecretKey{result.Identity.DeviceSecret(), result.Identity.AuditSecret()} {
				p, e := s.cipher.Decrypt(context.Background(), snapshot.secrets[i], identityAAD(snapshot.progress, ref), h)
				expect(t, e, nil)
				defer p.Destroy()
				plaintext = append(plaintext, p)
				wrong := result.Identity.DeviceSecret()
				if i == 0 {
					wrong = result.Identity.AuditSecret()
				}
				bad, e := s.cipher.Decrypt(context.Background(), snapshot.secrets[i], identityAAD(snapshot.progress, wrong), h)
				bad.Destroy()
				if e == nil {
					t.Fatal("device/audit ciphertext interchangeable")
				}
			}
			for _, name := range []string{localfs.DatabaseFileName, localfs.DatabaseFileName + "-wal"} {
				raw, e := os.ReadFile(filepath.Join(opts.Directory.Path, name))
				if os.IsNotExist(e) && strings.HasSuffix(name, "-wal") {
					continue
				}
				expect(t, e, nil)
				for _, secret := range append(plaintext, req.Password, key) {
					expect(t, secret.Use(func(p []byte) error {
						if bytes.Contains(raw, p) {
							t.Fatal("plaintext in database/WAL")
						}
						return nil
					}), nil)
				}
			}
			if _, err = json.Marshal(req); err == nil {
				t.Fatal("password request serialized")
			}
			h.Destroy()
			key.Destroy()
			expect(t, store.Close(context.Background()), nil)
			store, err = sqlite.Open(context.Background(), opts)
			expect(t, err, nil)
			defer store.Close(context.Background())
			s = identityInitializer(t, store, false)
			s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("regenerated committed identity"); return 0, nil })
			replayed, err := s.Initialize(context.Background(), req)
			expect(t, err, nil)
			if replayed != result {
				t.Fatal("restart lost original result")
			}
			wrong := req
			wrong.Password = testSecret(t, "wrong-password")
			got, err := s.Initialize(context.Background(), wrong)
			expect(t, err, domaincore.ErrSecretAuthentication)
			expectIdentityFailure(t, got, err)
		})
	}
}

func TestIdentityInitializationRejectsUnboundProofBeforeStorage(t *testing.T) {
	for _, kind := range []string{"signature", "body", "role", "environment", "public-key", "resource", "request", "idempotency", "body-type", "version", "sequence", "expired", "future", "long-window"} {
		t.Run(kind, func(t *testing.T) {
			store, _ := emptyInitStore(t)
			s := identityInitializer(t, store, true)
			req := identityInitRequest(t, s)
			private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{51}, 32))
			defer clear(private)
			m := &req.Authorization.Message
			switch kind {
			case "signature":
				req.Authorization.Signature[0] ^= 1
			case "body":
				m.Header.BodyHash[0] ^= 1
			case "role":
				req.Intent.NodeRole = domaincore.RolePolicy
			case "environment":
				req.Intent.Environment = "other"
			case "public-key":
				req.Intent.OwnerPublicKey[0] ^= 1
			case "resource":
				m.Header.Resource.InstanceID = "other"
			case "request":
				m.Request.RequestID = "other"
			case "idempotency":
				m.Request.IdempotencyKey = "other"
			case "body-type":
				m.Header.BodyType = "owner.rotate.v1"
			case "version":
				m.Header.CredentialVersion = 2
			case "sequence":
				m.CommandSequence = 2
				m.PreviousCommandHash[0] = 1
			case "expired":
				m.IssuedAt -= 3600000
				m.Expiry -= 3600000
			case "future":
				m.IssuedAt += 60000
				m.Expiry += 60000
			case "long-window":
				m.Expiry += 3600000
			}
			if kind != "signature" {
				resignInit(t, s, &req, private)
			}
			got, err := s.Initialize(context.Background(), req)
			expectIdentityFailure(t, got, err)
			_, err = s.prepare.Inspect(context.Background(), testInstance)
			expect(t, err, domaincore.ErrNotFound)
		})
	}
}

type identityMarkTx struct {
	storageports.TxPorts
	mark *string
}

func (v identityMarkTx) InstanceIdentity() storageports.InstanceIdentityRepository {
	return identityMarkRepository{v.TxPorts.InstanceIdentity(), v.mark}
}

type identityMarkRepository struct {
	storageports.InstanceIdentityRepository
	mark *string
}

func (r identityMarkRepository) CreateBinding(ctx context.Context, v identitymodel.InstanceInitBinding) error {
	*r.mark = "binding"
	return r.InstanceIdentityRepository.CreateBinding(ctx, v)
}

func (r identityMarkRepository) CreateIdentity(ctx context.Context, v identitymodel.InstanceIdentityRecord) error {
	*r.mark = "identity"
	return r.InstanceIdentityRepository.CreateIdentity(ctx, v)
}

func TestIdentityInitializationCommitRecovery(t *testing.T) {
	for _, stage := range []string{"binding", "identity"} {
		for _, mode := range []string{"rollback", "unknown-before", "unknown-after", "panic-before", "panic-after"} {
			t.Run(stage+"/"+mode, func(t *testing.T) {
				store, opts := emptyInitStore(t)
				fault := uowFunc(func(ctx context.Context, fn func(storageports.TxPorts) error) error {
					mark := ""
					err := store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
						if e := fn(identityMarkTx{tx, &mark}); e != nil {
							return e
						}
						if mark == stage {
							if mode == "panic-before" {
								panic("identity commit panic")
							}
							if mode == "rollback" || mode == "unknown-before" {
								return domaincore.ErrStorageFailure
							}
						}
						return nil
					})
					if mark == stage && mode == "unknown-before" {
						return domaincore.ErrCommitUnknown
					}
					if err == nil && mark == stage {
						if mode == "unknown-after" {
							return domaincore.ErrCommitUnknown
						}
						if mode == "panic-after" {
							panic("identity commit panic")
						}
					}
					return err
				})
				s := identityInitializer(t, fault, true)
				req := identityInitRequest(t, s)
				func() {
					if strings.HasPrefix(mode, "panic") {
						defer func() {
							if recover() != "identity commit panic" {
								t.Fatal("missing panic")
							}
						}()
					}
					got, err := s.Initialize(context.Background(), req)
					expectIdentityFailure(t, got, err)
					if strings.HasPrefix(mode, "unknown") {
						expect(t, err, domaincore.ErrCommitUnknown)
					}
				}()
				expect(t, store.Close(context.Background()), nil)
				store, err := sqlite.Open(context.Background(), opts)
				expect(t, err, nil)
				defer store.Close(context.Background())
				s = identityInitializer(t, store, true)
				before, err := s.read(context.Background(), testInstance)
				expect(t, err, nil)
				committed := stage == "identity" && (mode == "unknown-after" || mode == "panic-after")
				if (before.progress.parent.State == domaincore.InstanceInitialized) != committed {
					t.Fatal("partial final commit")
				}
				if committed {
					s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("regenerated committed seed"); return 0, nil })
				}
				if before.binding.Intent.InstanceID != "" {
					other := req
					signInit(t, s, &other, 52)
					got, err := s.Initialize(context.Background(), other)
					expect(t, err, domaincore.ErrIdempotencyConflict)
					expectIdentityFailure(t, got, err)
				}
				got, err := s.Initialize(context.Background(), req)
				expect(t, err, nil)
				if got.Progress.OperationID != req.Intent.OperationID || got.Progress.OperationState != domaincore.OperationSucceeded {
					t.Fatal("resumed wrong operation")
				}
			})
		}
	}
}

type identityCipherFault struct {
	cryptoports.EnvelopeCipher
	stage  string
	calls  int
	seeds  []secretmodel.SecretBytes
	handle secretmodel.DataKeyHandle
	cancel context.CancelFunc
}

func (c *identityCipherFault) Encrypt(ctx context.Context, p secretmodel.SecretBytes, a secretmodel.SecretAAD, h secretmodel.DataKeyHandle) (secretmodel.EncryptedSecretEnvelope, error) {
	c.calls++
	c.seeds = append(c.seeds, p)
	c.handle = h
	if c.calls == 2 {
		switch c.stage {
		case "encrypt":
			return secretmodel.EncryptedSecretEnvelope{}, errors.New("CANARY-cipher")
		case "cancel":
			c.cancel()
		case "panic":
			panic("identity cipher panic")
		}
	}
	return c.EnvelopeCipher.Encrypt(ctx, p, a, h)
}

func TestIdentityInitializationSecretCleanupAndRetry(t *testing.T) {
	for _, stage := range []string{"encrypt", "cancel", "panic"} {
		t.Run(stage, func(t *testing.T) {
			store, _ := emptyInitStore(t)
			s := identityInitializer(t, store, true)
			req := identityInitRequest(t, s)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cipher := &identityCipherFault{EnvelopeCipher: s.cipher, stage: stage, cancel: cancel}
			s.cipher = cipher
			func() {
				if stage == "panic" {
					defer func() {
						if recover() != "identity cipher panic" {
							t.Fatal("missing panic")
						}
					}()
				}
				got, err := s.Initialize(ctx, req)
				expectIdentityFailure(t, got, err)
			}()
			for _, seed := range cipher.seeds {
				if seed.Len() != 0 {
					t.Fatal("identity seed retained")
				}
			}
			derived, err := cipher.handle.Derive(secretmodel.PurposeDeviceAudit)
			derived.Destroy()
			if err == nil {
				t.Fatal("init handle survived")
			}
			before, err := s.read(context.Background(), testInstance)
			expect(t, err, nil)
			if before.binding.Intent != req.Intent || before.identity.InstanceID != "" || before.versions != [2]domaincore.StateVersion{} {
				t.Fatal("partial identity material committed")
			}
			s.cipher = envelopecipher.XChaCha20Poly1305{}
			_, err = s.Initialize(context.Background(), req)
			expect(t, err, nil)
		})
	}
}

func TestIdentityInitializationRejectsMissingOrSwappedCommittedSecret(t *testing.T) {
	for _, kind := range []string{"missing", "swapped", "wrong-public", "wrong-body"} {
		t.Run(kind, func(t *testing.T) {
			store, _ := emptyInitStore(t)
			s := identityInitializer(t, store, true)
			req := identityInitRequest(t, s)
			result, err := s.Initialize(context.Background(), req)
			expect(t, err, nil)
			if kind == "missing" {
				expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
					return tx.Secrets().Delete(tx.Context(), result.Identity.DeviceSecret(), 1)
				}), nil)
			} else {
				s.store = uowFunc(func(ctx context.Context, fn func(storageports.TxPorts) error) error {
					return store.WithinTransaction(ctx, func(tx storageports.TxPorts) error { return fn(identityCorruptTx{tx, kind}) })
				})
			}
			s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("repaired committed identity by regeneration"); return 0, nil })
			got, err := s.Initialize(context.Background(), req)
			expectIdentityFailure(t, got, err)
		})
	}
}

type identityCorruptTx struct {
	storageports.TxPorts
	kind string
}

func (v identityCorruptTx) Secrets() storageports.SecretBlobStore {
	return identityCorruptSecrets{v.TxPorts.Secrets(), v.kind}
}

func (v identityCorruptTx) InstanceIdentity() storageports.InstanceIdentityRepository {
	return identityCorruptRepository{v.TxPorts.InstanceIdentity(), v.kind}
}

type identityCorruptSecrets struct {
	storageports.SecretBlobStore
	kind string
}

func (v identityCorruptSecrets) Get(ctx context.Context, k secretmodel.SecretKey) (secretmodel.EncryptedSecretEnvelope, domaincore.StateVersion, error) {
	if v.kind == "swapped" {
		r := identitymodel.InstanceIdentityRecord{InstanceID: k.Scope.InstanceID}
		if k == r.DeviceSecret() {
			k = r.AuditSecret()
		} else {
			k = r.DeviceSecret()
		}
	}
	return v.SecretBlobStore.Get(ctx, k)
}

type identityCorruptRepository struct {
	storageports.InstanceIdentityRepository
	kind string
}

func (v identityCorruptRepository) GetIdentity(ctx context.Context, id domaincore.InstanceID) (identitymodel.InstanceIdentityRecord, error) {
	r, e := v.InstanceIdentityRepository.GetIdentity(ctx, id)
	if e == nil && v.kind == "wrong-public" {
		r.DevicePublicKey[0] ^= 1
	}
	return r, e
}

func (v identityCorruptRepository) GetBinding(ctx context.Context, id domaincore.InstanceID) (identitymodel.InstanceInitBinding, error) {
	r, e := v.InstanceIdentityRepository.GetBinding(ctx, id)
	if e == nil && v.kind == "wrong-body" {
		r.BodyHash[0] ^= 1
	}
	return r, e
}
