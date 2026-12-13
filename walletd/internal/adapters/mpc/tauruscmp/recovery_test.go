package tauruscmp

import (
	"bytes"
	"context"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	eth "github.com/ethereum/go-ethereum/crypto"
	"os"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"strings"
	"testing"
)

func TestRecoveryRestoresCompletePartyConfigAndAuthenticatesEverySection(t *testing.T) {
	ctx := context.Background()
	scope := testScope()
	plain, info, e := encodeConfig(ctx, scope, publicConfigs(t)[0])
	if e != nil {
		t.Fatal(e)
	}
	defer plain.Destroy()
	key, _ := secret.NewSecretBytes(bytes.Repeat([]byte{11}, 32))
	defer key.Destroy()
	wrong, _ := secret.NewSecretBytes(bytes.Repeat([]byte{12}, 32))
	defer wrong.Destroy()
	v := mpc.BackupIdentity{Scope: scope, CreationID: "CREATE1", SessionID: strings.Repeat("ab", 32), CreatedAt: 25, Root: info.RootPublicKey, ConfigID: info.ConfigID, ChainHash: info.ChainKeyHash}
	id, _ := wm.RawRecoveryID(bytes.Repeat([]byte{11}, 32))
	v.Protection = wm.BackupProtection{Provider: wm.BackupRaw32, KeyRef: hex.EncodeToString(id[:])}
	protector, e := (backupkey.Local{}).Open(ctx, v.Protection, key)
	if e != nil {
		t.Fatal(e)
	}
	defer protector.Close()
	otherID, _ := wm.RawRecoveryID(bytes.Repeat([]byte{12}, 32))
	another, e := (backupkey.Local{}).Open(ctx, wm.BackupProtection{Provider: wm.BackupRaw32, KeyRef: hex.EncodeToString(otherID[:])}, wrong)
	if e != nil {
		t.Fatal(e)
	}
	defer another.Close()
	codec := RecoveryCodec{}
	p, e := codec.Seal(ctx, v, plain, protector)
	if e != nil {
		t.Fatal(e)
	}
	restored, e := codec.Restore(ctx, v, p, protector)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Destroy()
	got, e := InspectConfig(ctx, scope, restored)
	if e != nil || got != info {
		t.Fatal("incomplete backup")
	}
	if _, e = codec.Restore(ctx, v, p, another); e == nil {
		t.Fatal("wrong offline key")
	}
	swapped := v
	swapped.Scope.Role = "policy"
	if _, e = codec.Restore(ctx, swapped, p, protector); e == nil {
		t.Fatal("swapped roles")
	}
	header, _ := backupHeader(v, p.Version())
	for _, offset := range []int{len(wm.BackupMagic) + 4, len(header), len(header) + 33, len(header) + 58, len(header) + 83, p.Size() - 1} {
		b := p.Bytes()
		b[offset] ^= 1
		damaged, e := wm.NewConfigBackup(b)
		if e == nil {
			_, e = codec.Restore(ctx, v, damaged, protector)
		}
		if e == nil {
			t.Fatal("accepted damaged package", offset)
		}
	}
	scalar, _ := secret.NewSecretBytes(bytes.Repeat([]byte{1}, 32))
	defer scalar.Destroy()
	if _, e = codec.Seal(ctx, v, scalar, protector); e == nil {
		t.Fatal("accepted bare share")
	}
	second, e := codec.Seal(ctx, v, plain, protector)
	if e != nil || p.Hash() == second.Hash() {
		t.Fatal("backup key or nonces reused")
	}
}

func TestHistoricalRecoveryPackageFromPreProtectorRelease(t *testing.T) {
	raw, e := os.ReadFile("testdata/recovery-v1-a.bin")
	if e != nil {
		t.Fatal(e)
	}
	pkt, e := wm.NewConfigBackup(raw)
	if e != nil {
		t.Fatal(e)
	}
	c := context.Background()
	s := testScope()
	orig, i, e := encodeConfig(c, s, publicConfigs(t)[0])
	if e != nil {
		t.Fatal(e)
	}
	defer orig.Destroy()
	keyBytes := bytes.Repeat([]byte{11}, 32)
	key, _ := secret.NewSecretBytes(keyBytes)
	defer key.Destroy()
	id, _ := wm.RawRecoveryID(keyBytes)
	ref := wm.BackupProtection{Provider: wm.BackupRaw32, KeyRef: hex.EncodeToString(id[:])}
	grant, e := (backupkey.Local{}).Open(c, ref, key)
	if e != nil {
		t.Fatal(e)
	}
	defer grant.Close()
	v := mpc.BackupIdentity{Scope: s, CreationID: "CREATE1", SessionID: strings.Repeat("ab", 32), CreatedAt: 25, Root: i.RootPublicKey, ChainHash: i.ChainKeyHash, ConfigID: i.ConfigID, Protection: ref}
	got, e := (RecoveryCodec{}).Restore(c, v, pkt, grant)
	if e != nil {
		t.Fatal(e)
	}
	defer got.Destroy()
	info, e := InspectConfig(c, s, got)
	if e != nil || info != i {
		t.Fatal("historical Config did not recover")
	}
}

func TestRecoveredPairSignsInIsolation(t *testing.T) {
	f := newOperationFixture(t)
	ctx := context.Background()
	for i := range f.blobs {
		raw := bytes.Repeat([]byte{byte(31 + i)}, 32)
		rk, _ := secret.NewSecretBytes(raw)
		defer rk.Destroy()
		hash, _ := wm.RawRecoveryID(raw)
		ref := wm.BackupProtection{Provider: wm.BackupRaw32, KeyRef: hex.EncodeToString(hash[:])}
		key, e := (backupkey.Local{}).Open(ctx, ref, rk)
		if e != nil {
			t.Fatal(e)
		}
		defer key.Close()
		info := f.infos[i]
		id := mpc.BackupIdentity{Scope: f.scopes[i], CreationID: "W1-create", SessionID: f.d.Scope.SessionID, CreatedAt: f.d.CreatedAt, ConfigID: info.ConfigID, Root: info.RootPublicKey, ChainHash: info.ChainKeyHash, Protection: ref}
		pkg, e := (RecoveryCodec{}).Seal(ctx, id, f.blobs[i], key)
		if e != nil {
			t.Fatal(e)
		}
		f.blobs[i].Destroy()
		bad := id
		bad.ConfigID[0] ^= 1
		if _, e = (RecoveryCodec{}).Restore(ctx, bad, pkg, key); e == nil {
			t.Fatal("mixed generation")
		}
		f.blobs[i], e = (RecoveryCodec{}).Restore(ctx, id, pkg, key)
		if e != nil {
			t.Fatal(e)
		}
		defer f.blobs[i].Destroy()
	}
	var result [2]signing.SignatureResult
	errs := exercisePair(t, f.d, func(c context.Context, i int, w mpc.MessageIO) error {
		r, e := directSign(c, f.d, f.scopes[i].Role, f.params, f.read(i), w, recordedCommit)
		result[i] = r
		return e
	})
	if errs != [2]error{} || result[0] != result[1] || !eth.VerifySignature(f.params.PublicKey[:], f.params.Input.SigningDigest[:], result[0].Signature[:64]) {
		t.Fatal("recovered signatures", errs)
	}
}
