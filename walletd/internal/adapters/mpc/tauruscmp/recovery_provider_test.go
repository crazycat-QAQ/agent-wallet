package tauruscmp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"strings"
	"testing"
)

// An opaque, variable-sized test wrapper exercises the external protector port.
// There is no AWS credential, network implementation or production test switch.
type opaqueBackup struct {
	port.BackupKeyProtector
	ref wm.BackupProtection
}

func (p opaqueBackup) Ref() wm.BackupProtection { return p.ref }
func (p opaqueBackup) Wrap(c context.Context, v port.BackupWrapContext, dek secret.SecretBytes) ([]byte, error) {
	raw, e := p.BackupKeyProtector.Wrap(c, v, dek)
	if e != nil {
		return nil, e
	}
	return append(bytes.Repeat([]byte{42}, 129), raw...), nil
}
func (p opaqueBackup) Unwrap(c context.Context, v port.BackupWrapContext, raw []byte) (secret.SecretBytes, error) {
	if len(raw) < 129 || !bytes.Equal(raw[:129], bytes.Repeat([]byte{42}, 129)) {
		return secret.SecretBytes{}, core.ErrRecoveryPackageInvalid
	}
	return p.BackupKeyProtector.Unwrap(c, v, raw[129:])
}
func TestV2OpaqueProtectorAndLength(t *testing.T) {
	c := context.Background()
	s := testScope()
	plain, info, e := encodeConfig(c, s, publicConfigs(t)[0])
	if e != nil {
		t.Fatal(e)
	}
	defer plain.Destroy()
	seed := bytes.Repeat([]byte{21}, 32)
	rk, _ := secret.NewSecretBytes(seed)
	defer rk.Destroy()
	id, _ := wm.RawRecoveryID(seed)
	inner, e := (backupkey.Local{}).Open(c, wm.BackupProtection{Provider: "raw32", KeyRef: hex.EncodeToString(id[:])}, rk)
	if e != nil {
		t.Fatal(e)
	}
	defer inner.Close()
	p := opaqueBackup{inner, wm.BackupProtection{Provider: "aws-kms", KeyRef: "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"}}
	v := mpc.BackupIdentity{Scope: s, Protection: p.Ref(), CreationID: "CREATE1", SessionID: strings.Repeat("12", 32), CreatedAt: 20, Root: info.RootPublicKey, ConfigID: info.ConfigID, ChainHash: info.ChainKeyHash}
	codec := RecoveryCodec{}
	pkg, e := codec.Seal(c, v, plain, p)
	if e != nil || pkg.Version() != 2 {
		t.Fatal("v2 seal", e)
	}
	got, e := codec.Restore(c, v, pkg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer got.Destroy()
	packet, e := parseBackup(v, pkg)
	if e != nil || len(packet.wrapped) != 177 {
		t.Fatal("opaque wrapping truncated")
	}
	different := v
	different.Protection.KeyRef += "0"
	if codec.CheckPackage(different, pkg) == nil {
		t.Fatal("substituted key reference")
	}
	if _, e = codec.Restore(c, v, pkg, inner); e == nil {
		t.Fatal("wrong protector")
	}
	for _, n := range []uint32{0, 1, 48, 176, 178, wm.MaxWrappedBackupDEK + 1, 0xffffffff} {
		raw := pkg.Bytes()
		binary.BigEndian.PutUint32(raw[len(packet.header):], n)
		bad, _ := wm.NewConfigBackup(raw)
		if _, e = codec.Restore(c, v, bad, p); e == nil {
			t.Fatal("forged wrapped length", n)
		}
	}
	raw := pkg.Bytes()
	raw[len(wm.BackupMagicV2)-2] = '9'
	if _, e = wm.NewConfigBackup(raw); e == nil {
		t.Fatal("unknown version")
	}
}
