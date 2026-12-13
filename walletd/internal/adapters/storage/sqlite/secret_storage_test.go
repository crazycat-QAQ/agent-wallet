//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
)

// Shape fixtures are not authentic ciphertext; crypto roundtrips are tested
// separately. Storage must never claim that these shape checks prove authenticity.
func keyFixture(t *testing.T, scope secretmodel.SecretScope) secretmodel.WrappedKeyMaterial {
	t.Helper()
	params, err := secretmodel.DefaultArgon2idParameters().MarshalBinary()
	checkError(t, err, nil)
	c := secretmodel.KeyWrapContext{Scope: scope, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1, ProtectorID: secretmodel.ProtectorPassword}
	var encoded secretmodel.EncodedKeyWrapContext
	if scope.Kind == secretmodel.ScopeInstance {
		encoded, err = secretmodel.BuildInstanceKeyWrapContext(c)
	} else {
		encoded, err = secretmodel.BuildWalletKeyWrapContext(c)
	}
	checkError(t, err, nil)
	hash, err := encoded.Hash()
	checkError(t, err, nil)
	return secretmodel.WrappedKeyMaterial{EnvelopeVersion: 1, ProtectorID: secretmodel.ProtectorPassword, WrapAlgorithm: secretmodel.CipherXChaCha20Poly1305, KDF: "argon2id", KDFParameters: params, Salt: bytes.Repeat([]byte{2}, 16), Nonce: bytes.Repeat([]byte{3}, 24), Ciphertext: bytes.Repeat([]byte{4}, 48), ContextHash: hash}
}

func secretFixtures(t *testing.T) (secretmodel.InstanceKeyEnvelope, secretmodel.WalletKeyEnvelope, secretmodel.SecretKey, secretmodel.EncryptedSecretEnvelope) {
	t.Helper()
	is := secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance-1"}
	ws := secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: "instance-1", WalletID: "wallet-1"}
	return secretmodel.InstanceKeyEnvelope{InstanceID: is.InstanceID, DataKeyVersion: 1, WrappedIDK: keyFixture(t, is)},
		secretmodel.WalletKeyEnvelope{Ref: domaincore.WalletRef{InstanceID: ws.InstanceID, WalletID: ws.WalletID}, DataKeyVersion: 1, WrappedWDK: keyFixture(t, ws)},
		secretmodel.SecretKey{Scope: ws, Type: secretmodel.SecretSeed, LogicalKey: "root"},
		secretmodel.EncryptedSecretEnvelope{EnvelopeVersion: 1, CipherAlgorithm: secretmodel.CipherXChaCha20Poly1305, DataKeyVersion: 1, Purpose: secretmodel.PurposeSeed, Nonce: bytes.Repeat([]byte{5}, 24), Ciphertext: bytes.Repeat([]byte{6}, 48), AADHash: [32]byte{7}}
}

func seedSecretParents(t *testing.T, s *Store) {
	t.Helper()
	initializeRepo(t, s, domaincore.RoleLocal)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		if err := p.Wallets().Create(p.Context(), repoWallet("wallet-1")); err != nil {
			return err
		}
		return p.Wallets().Create(p.Context(), repoWallet("wallet-2"))
	}), nil)
}

func wantVersion(t *testing.T, got domaincore.StateVersion, err error, want domaincore.StateVersion, wantErr error) {
	t.Helper()
	checkError(t, err, wantErr)
	if got != want {
		t.Fatalf("version got %d want %d", got, want)
	}
}

func putFixtures(t *testing.T, p storageports.TxPorts) {
	t.Helper()
	i, w, k, b := secretFixtures(t)
	ctx := p.Context()
	v, err := p.InstanceKeys().Put(ctx, i.InstanceID, nil, i)
	wantVersion(t, v, err, 1, nil)
	v, err = p.WalletKeys().Put(ctx, w.Ref, nil, w)
	wantVersion(t, v, err, 1, nil)
	v, err = p.Secrets().Put(ctx, k, nil, b)
	wantVersion(t, v, err, 1, nil)
}

func TestSecretStoresRoundtripCASAndReopen(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedSecretParents(t, s)
	i, w, k, b := secretFixtures(t)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { putFixtures(t, p); return nil }), nil)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		ctx := p.Context()
		gotI, v, err := p.InstanceKeys().Get(ctx, i.InstanceID)
		wantVersion(t, v, err, 1, nil)
		gotW, v, err := p.WalletKeys().Get(ctx, w.Ref)
		wantVersion(t, v, err, 1, nil)
		gotB, v, err := p.Secrets().Get(ctx, k)
		wantVersion(t, v, err, 1, nil)
		if !reflect.DeepEqual(gotI, i) || !reflect.DeepEqual(gotW, w) || !reflect.DeepEqual(gotB, b) {
			t.Fatal("ciphertext roundtrip mismatch")
		}
		gotI.WrappedIDK.Ciphertext[0] ^= 1
		gotW.WrappedWDK.KDFParameters[0] ^= 1
		gotB.Nonce[0] ^= 1
		again, _, err := p.Secrets().Get(ctx, k)
		checkError(t, err, nil)
		if !reflect.DeepEqual(again, b) {
			t.Fatal("read buffers alias storage")
		}
		one := domaincore.StateVersion(1)
		for _, put := range []func(*domaincore.StateVersion) (domaincore.StateVersion, error){
			func(e *domaincore.StateVersion) (domaincore.StateVersion, error) {
				return p.InstanceKeys().Put(ctx, i.InstanceID, e, i)
			},
			func(e *domaincore.StateVersion) (domaincore.StateVersion, error) {
				return p.WalletKeys().Put(ctx, w.Ref, e, w)
			},
			func(e *domaincore.StateVersion) (domaincore.StateVersion, error) {
				return p.Secrets().Put(ctx, k, e, b)
			},
		} {
			v, err := put(nil)
			wantVersion(t, v, err, 0, domaincore.ErrAlreadyExists)
			v, err = put(&one)
			wantVersion(t, v, err, 2, nil)
			v, err = put(&one)
			wantVersion(t, v, err, 0, domaincore.ErrVersionConflict)
			for _, bad := range []domaincore.StateVersion{0, domaincore.StateVersion(domaincore.MaxVersion), ^domaincore.StateVersion(0)} {
				v, err = put(&bad)
				wantVersion(t, v, err, 0, domaincore.ErrInvalidArgument)
			}
		}
		// Rewrap increments CAS without changing the data-key generation.
		gotI, v, err = p.InstanceKeys().Get(ctx, i.InstanceID)
		wantVersion(t, v, err, 2, nil)
		if gotI.DataKeyVersion != 1 {
			t.Fatal("CAS changed key generation")
		}
		return nil
	}), nil)
}

func TestSecretDeleteRecreateDoesNotReuseCAS(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	_, _, k, b := secretFixtures(t)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		ctx := p.Context()
		one := domaincore.StateVersion(1)
		v, err := p.Secrets().Put(ctx, k, nil, b)
		wantVersion(t, v, err, 1, nil)
		checkError(t, p.Secrets().Delete(ctx, k, 2), domaincore.ErrVersionConflict)
		checkError(t, p.Secrets().Delete(ctx, k, 1), nil)
		e, v, err := p.Secrets().Get(ctx, k)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		if !reflect.DeepEqual(e, secretmodel.EncryptedSecretEnvelope{}) {
			t.Fatal("error returned data")
		}
		checkError(t, p.Secrets().Delete(ctx, k, 1), domaincore.ErrNotFound)
		v, err = p.Secrets().Put(ctx, k, &one, b)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		v, err = p.Secrets().Put(ctx, k, nil, b)
		wantVersion(t, v, err, 3, nil)
		v, err = p.Secrets().Put(ctx, k, &one, b)
		wantVersion(t, v, err, 0, domaincore.ErrVersionConflict)
		checkError(t, p.Secrets().Delete(ctx, k, 1), domaincore.ErrVersionConflict)
		return p.Secrets().Delete(ctx, k, 3)
	}), nil)
	var count int
	checkError(t, s.db.QueryRow("SELECT count(*) FROM encrypted_secret_blobs WHERE deleted=1 AND state_version=4 AND ciphertext IS NULL AND nonce IS NULL AND aad_hash IS NULL").Scan(&count), nil)
	if count != 1 {
		t.Fatal("tombstone retained payload or reset version")
	}
}

func TestSecretStoresScopeValidationAndMissing(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	i, w, k, b := secretFixtures(t)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		ctx := p.Context()
		one := domaincore.StateVersion(1)
		v, err := p.InstanceKeys().Put(ctx, i.InstanceID, &one, i)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		v, err = p.WalletKeys().Put(ctx, w.Ref, &one, w)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		v, err = p.Secrets().Put(ctx, k, &one, b)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		putFixtures(t, p)
		_, v, err = p.InstanceKeys().Get(ctx, "")
		wantVersion(t, v, err, 0, domaincore.ErrInvalidArgument)
		_, v, err = p.InstanceKeys().Get(ctx, "instance-2")
		wantVersion(t, v, err, 0, domaincore.ErrScopeMismatch)
		other := w
		other.Ref.WalletID = "wallet-2"
		v, err = p.WalletKeys().Put(ctx, other.Ref, nil, w)
		wantVersion(t, v, err, 0, domaincore.ErrScopeMismatch)
		v, err = p.WalletKeys().Put(ctx, other.Ref, nil, other)
		wantVersion(t, v, err, 0, domaincore.ErrScopeMismatch) // hash binds wallet-1
		other.WrappedWDK = keyFixture(t, secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: "instance-1", WalletID: "wallet-2"})
		v, err = p.WalletKeys().Put(ctx, other.Ref, nil, other)
		wantVersion(t, v, err, 1, nil)
		other.Ref.WalletID = "missing"
		_, v, err = p.WalletKeys().Get(ctx, other.Ref)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		otherKey := k
		otherKey.Scope.WalletID = "wallet-2"
		_, v, err = p.Secrets().Get(ctx, otherKey)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		v, err = p.Secrets().Put(ctx, otherKey, nil, b)
		wantVersion(t, v, err, 1, nil) // storage is not AEAD authentication
		otherKey.Scope.InstanceID = "instance-2"
		_, v, err = p.Secrets().Get(ctx, otherKey)
		wantVersion(t, v, err, 0, domaincore.ErrScopeMismatch)
		bad := b.Clone()
		bad.Nonce = nil
		v, err = p.Secrets().Put(ctx, k, &one, bad)
		wantVersion(t, v, err, 0, domaincore.ErrInvalidEnvelope)
		bad = b.Clone()
		bad.EnvelopeVersion = 2
		v, err = p.Secrets().Put(ctx, k, &one, bad)
		wantVersion(t, v, err, 0, domaincore.ErrUnsupportedEnvelope)
		bad = b.Clone()
		bad.Purpose = secretmodel.PurposeMnemonic
		v, err = p.Secrets().Put(ctx, k, &one, bad)
		wantVersion(t, v, err, 0, domaincore.ErrScopeMismatch)
		badW := w.Clone()
		badW.WrappedWDK.KDFParameters[2] = 255
		v, err = p.WalletKeys().Put(ctx, w.Ref, &one, badW)
		wantVersion(t, v, err, 0, domaincore.ErrInvalidEnvelope)
		// All eight types, including authentication's non-identical purpose label.
		for _, typ := range []secretmodel.SecretType{secretmodel.SecretDeviceAudit, secretmodel.SecretMTLS, secretmodel.SecretInstanceAuthentication, secretmodel.SecretSeed, secretmodel.SecretMnemonic, secretmodel.SecretBIP39Passphrase, secretmodel.SecretMPCConfig, secretmodel.SecretRawTransaction} {
			key := k
			key.Type = typ
			key.LogicalKey = "all-types"
			blob := b.Clone()
			blob.Purpose = typ.Purpose()
			if typ.Purpose().ScopeKind() == secretmodel.ScopeInstance {
				key.Scope = secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance-1"}
			}
			v, err = p.Secrets().Put(ctx, key, nil, blob)
			wantVersion(t, v, err, 1, nil)
		}
		return nil
	}), nil)
}

func TestSecretStoresRollbackAndLifetime(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	i, w, k, _ := secretFixtures(t)
	for _, mode := range []string{"callback", "panic", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			func() {
				defer func() {
					if r := recover(); r != nil && (mode != "panic" || r != "stop") {
						panic(r)
					}
				}()
				err := s.WithinTransaction(ctx, func(p storageports.TxPorts) error {
					putFixtures(t, p)
					if mode == "panic" {
						panic("stop")
					}
					if mode == "cancel" {
						cancel()
						return nil
					}
					return domaincore.ErrInvalidTransition
				})
				if mode == "cancel" {
					checkError(t, err, context.Canceled)
				} else {
					checkError(t, err, domaincore.ErrInvalidTransition)
				}
			}()
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				_, v, err := p.InstanceKeys().Get(p.Context(), i.InstanceID)
				wantVersion(t, v, err, 0, domaincore.ErrNotFound)
				_, v, err = p.WalletKeys().Get(p.Context(), w.Ref)
				wantVersion(t, v, err, 0, domaincore.ErrNotFound)
				_, v, err = p.Secrets().Get(p.Context(), k)
				wantVersion(t, v, err, 0, domaincore.ErrNotFound)
				return nil
			}), nil)
		})
	}
	var escaped storageports.TxPorts
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { escaped = p; putFixtures(t, p); return nil }), nil)
	_, v, err := escaped.InstanceKeys().Get(context.Background(), i.InstanceID)
	wantVersion(t, v, err, 0, domaincore.ErrTransactionClosed)
	_, v, err = escaped.WalletKeys().Get(context.Background(), w.Ref)
	wantVersion(t, v, err, 0, domaincore.ErrTransactionClosed)
	_, v, err = escaped.Secrets().Get(context.Background(), k)
	wantVersion(t, v, err, 0, domaincore.ErrTransactionClosed)
}

func TestSecretCorruptionPoisonsTransactionAndReturnsNoPayload(t *testing.T) {
	for _, kind := range []string{"instance", "wallet", "blob", "tombstone"} {
		t.Run(kind, func(t *testing.T) {
			s := openStore(t, storeOptions(t))
			seedSecretParents(t, s)
			i, w, k, _ := secretFixtures(t)
			checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { putFixtures(t, p); return nil }), nil)
			query := map[string]string{
				"instance":  "UPDATE instance_key_envelopes SET context_hash=zeroblob(32)",
				"wallet":    "UPDATE wallet_key_envelopes SET kdf_parameters=zeroblob(12)",
				"blob":      "UPDATE encrypted_secret_blobs SET data_key_version=0",
				"tombstone": "UPDATE encrypted_secret_blobs SET deleted=1",
			}[kind]
			err := s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
				raw := p.(*transactionPorts).scope.tx
				_, err := raw.Exec("PRAGMA ignore_check_constraints=ON")
				checkError(t, err, nil)
				defer raw.Exec("PRAGMA ignore_check_constraints=OFF")
				_, err = raw.Exec(query)
				checkError(t, err, nil)
				var version domaincore.StateVersion
				switch kind {
				case "instance":
					e, v, eerr := p.InstanceKeys().Get(p.Context(), i.InstanceID)
					version = v
					err = eerr
					if !reflect.DeepEqual(e, secretmodel.InstanceKeyEnvelope{}) {
						t.Fatal("partial instance")
					}
				case "wallet":
					e, v, eerr := p.WalletKeys().Get(p.Context(), w.Ref)
					version = v
					err = eerr
					if !reflect.DeepEqual(e, secretmodel.WalletKeyEnvelope{}) {
						t.Fatal("partial wallet")
					}
				default:
					e, v, eerr := p.Secrets().Get(p.Context(), k)
					version = v
					err = eerr
					if !reflect.DeepEqual(e, secretmodel.EncryptedSecretEnvelope{}) {
						t.Fatal("partial blob")
					}
				}
				wantVersion(t, version, err, 0, domaincore.ErrStorageFailure)
				return nil // Ignored infrastructure failure must still roll back.
			})
			checkError(t, err, domaincore.ErrStorageFailure)
		})
	}
}

func TestSecretReopenPreservesBusinessRecords(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	seedSecretParents(t, initialStore)
	s := reopenBaselineStore(t, initialStore, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		_, err := p.Wallets().Get(p.Context(), repoWallet("wallet-1").Ref)
		if err != nil {
			return err
		}
		putFixtures(t, p)
		return nil
	}), nil)
	for _, table := range []string{"instance_key_envelopes", "wallet_key_envelopes", "encrypted_secret_blobs"} {
		var strict int
		checkError(t, s.db.QueryRow("SELECT strict FROM pragma_table_list WHERE schema='main' AND name=?", table).Scan(&strict), nil)
		if strict != 1 {
			t.Fatal("non-STRICT secret table")
		}
	}
	checkError(t, s.QuickCheck(context.Background()), nil)
}

func TestSecretCASAcrossTransactions(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	i, w, k, b := secretFixtures(t)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { putFixtures(t, p); return nil }), nil)
	// Two requests read the same committed version. SQLite serializes writes;
	// the second request must still present its original (now stale) version.
	expected := domaincore.StateVersion(1)
	for n := 0; n < 2; n++ {
		checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
			want := domaincore.StateVersion(2)
			var wantErr error
			if n == 1 {
				want = 0
				wantErr = domaincore.ErrVersionConflict
			}
			v, err := p.InstanceKeys().Put(p.Context(), i.InstanceID, &expected, i)
			wantVersion(t, v, err, want, wantErr)
			v, err = p.WalletKeys().Put(p.Context(), w.Ref, &expected, w)
			wantVersion(t, v, err, want, wantErr)
			v, err = p.Secrets().Put(p.Context(), k, &expected, b)
			wantVersion(t, v, err, want, wantErr)
			return nil
		}), nil)
	}
}

func TestSecretSQLConstraintsAndVersionExhaustion(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	i, w, k, b := secretFixtures(t)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error { putFixtures(t, p); return nil }), nil)
	for _, query := range []string{
		"UPDATE instance_key_envelopes SET instance_id='missing'",
		"UPDATE wallet_key_envelopes SET wallet_id='missing'",
		"UPDATE instance_key_envelopes SET ciphertext=zeroblob(32)",
		"UPDATE wallet_key_envelopes SET salt=NULL",
		"UPDATE wallet_key_envelopes SET envelope_version=2",
		"UPDATE wallet_key_envelopes SET state_version=0",
		"UPDATE encrypted_secret_blobs SET wallet_id='missing'",
		"UPDATE encrypted_secret_blobs SET secret_scope='instance'",
		"UPDATE encrypted_secret_blobs SET purpose='wallet/mnemonic/v1'",
		"UPDATE encrypted_secret_blobs SET logical_key=''",
		"UPDATE encrypted_secret_blobs SET ciphertext=NULL",
		"UPDATE encrypted_secret_blobs SET nonce=zeroblob(23)",
		"UPDATE encrypted_secret_blobs SET aad_hash=zeroblob(32)",
		"UPDATE encrypted_secret_blobs SET data_key_version=0",
		"UPDATE encrypted_secret_blobs SET deleted=1",
		"UPDATE encrypted_secret_blobs SET state_version=9223372036854775808",
	} {
		_, err := s.db.Exec(query)
		requireConstraint(t, err)
	}
	almost := domaincore.StateVersion(domaincore.MaxVersion - 1)
	for _, table := range []string{"instance_key_envelopes", "wallet_key_envelopes", "encrypted_secret_blobs"} {
		_, err := s.db.Exec("UPDATE "+table+" SET state_version=?", int64(almost))
		checkError(t, err, nil)
	}
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		v, err := p.InstanceKeys().Put(p.Context(), i.InstanceID, &almost, i)
		wantVersion(t, v, err, almost+1, nil)
		v, err = p.WalletKeys().Put(p.Context(), w.Ref, &almost, w)
		wantVersion(t, v, err, almost+1, nil)
		v, err = p.Secrets().Put(p.Context(), k, &almost, b)
		wantVersion(t, v, err, almost+1, nil)
		max := almost + 1
		v, err = p.InstanceKeys().Put(p.Context(), i.InstanceID, &max, i)
		wantVersion(t, v, err, 0, domaincore.ErrInvalidArgument)
		v, err = p.WalletKeys().Put(p.Context(), w.Ref, &max, w)
		wantVersion(t, v, err, 0, domaincore.ErrInvalidArgument)
		checkError(t, p.Secrets().Delete(p.Context(), k, max), domaincore.ErrInvalidArgument)
		return nil
	}), nil)
}

func TestSecretStoresShareBusinessRollbackAndCallCancellation(t *testing.T) {
	s := openStore(t, storeOptions(t))
	seedSecretParents(t, s)
	i, _, k, b := secretFixtures(t)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		putFixtures(t, p)
		if err := p.Operations().Create(p.Context(), repoOperation("secret-op")); err != nil {
			return err
		}
		return domaincore.ErrInvalidTransition
	}), domaincore.ErrInvalidTransition)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		_, err := p.Operations().Get(p.Context(), repoOperation("secret-op").Ref)
		checkError(t, err, domaincore.ErrNotFound)
		_, v, err := p.InstanceKeys().Get(p.Context(), i.InstanceID)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		v, err = p.InstanceKeys().Put(p.Context(), i.InstanceID, nil, i)
		wantVersion(t, v, err, 1, nil)
		ctx, cancel := context.WithCancel(p.Context())
		cancel()
		v, err = p.Secrets().Put(ctx, k, nil, b)
		wantVersion(t, v, err, 0, context.Canceled)
		return nil // Cancellation must poison earlier writes too.
	}), context.Canceled)
	checkError(t, s.WithinTransaction(context.Background(), func(p storageports.TxPorts) error {
		_, v, err := p.InstanceKeys().Get(p.Context(), i.InstanceID)
		wantVersion(t, v, err, 0, domaincore.ErrNotFound)
		return nil
	}), nil)
}
