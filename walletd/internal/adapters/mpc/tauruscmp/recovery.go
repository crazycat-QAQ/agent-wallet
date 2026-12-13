package tauruscmp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"golang.org/x/crypto/chacha20poly1305"
)

type RecoveryCodec struct{}

const backupProfileV2 = "secp256k1/cmp-2of2/xchacha20poly1305-dek/v2"
const backupProfile = "secp256k1/cmp-2of2/xchacha20poly1305-hkdf-sha256/v1"

func backupHeader(v mpc.BackupIdentity, version uint32) ([]byte, error) {
	s := v.Scope
	if s.Validate() != nil || !v.CreationID.Valid() || !m.ValidSessionID(v.SessionID) || v.CreatedAt == 0 || v.CreatedAt > identity.MaxMessageTime || v.ConfigID == (identity.MessageDigest{}) || v.ChainHash == (identity.MessageDigest{}) || v.Root[0] != 2 && v.Root[0] != 3 {
		return nil, core.ErrScopeMismatch
	}
	magic, profile := wm.BackupMagic, backupProfile
	switch version {
	case 1:
		if !v.Protection.IsRaw32() {
			return nil, core.ErrScopeMismatch
		}
	case 2:
		if !v.Protection.Valid() {
			return nil, core.ErrScopeMismatch
		}
		magic, profile = wm.BackupMagicV2, backupProfileV2
	default:
		return nil, core.ErrRecoveryPackageInvalid
	}
	b := []byte(magic)
	fields := []string{profile, LibraryCommit, s.ProtocolID, s.Environment, string(s.WalletID), s.KeyRef, string(s.LocalInstance), string(s.PolicyInstance), s.LocalParty, s.PolicyParty, string(s.Role), string(v.CreationID), v.SessionID}
	if version == 2 {
		fields = append(fields, v.Protection.Provider, v.Protection.KeyRef)
	}
	for _, str := range fields {
		b = binary.BigEndian.AppendUint16(b, uint16(len(str)))
		b = append(b, str...)
	}
	b = binary.BigEndian.AppendUint32(b, ConfigEncodingVersion)
	b = binary.BigEndian.AppendUint64(b, uint64(v.CreatedAt))
	b = append(b, v.Root[:]...)
	b = append(b, v.ChainHash[:]...)
	return append(b, v.ConfigID[:]...), nil
}
func checkBackupConfig(ctx context.Context, v mpc.BackupIdentity, plain secret.SecretBytes) error {
	info, e := InspectActiveConfig(ctx, v.Scope, plain, v.ConfigID)
	if e != nil || info.RootPublicKey != v.Root || info.ChainKeyHash != v.ChainHash {
		return core.ErrRecoveryPackageInvalid
	}
	return nil
}
func (RecoveryCodec) Seal(ctx context.Context, v mpc.BackupIdentity, plain secret.SecretBytes, key port.BackupKeyProtector) (wm.ConfigBackup, error) {
	var zero wm.ConfigBackup
	if ctx == nil || key == nil || key.Ref() != v.Protection || !v.Protection.Valid() {
		return zero, core.ErrRecoveryPackageInvalid
	}
	header, e := backupHeader(v, 2)
	if e != nil {
		return zero, e
	}
	if e = checkBackupConfig(ctx, v, plain); e != nil {
		return zero, e
	}
	var randomness [32 + 32 + 24 + 24]byte
	defer clear(randomness[:])
	if n, e := (entropy.System{}).Read(randomness[:]); e != nil || n != len(randomness) {
		return zero, core.ErrEntropyFailure
	}
	dek, salt, wn, pn := randomness[:32], randomness[32:64], randomness[64:88], randomness[88:]
	header = append(header, salt...)
	header = append(header, wn...)
	header = append(header, pn...)
	payload, e := chacha20poly1305.NewX(dek)
	if e != nil {
		return zero, e
	}
	var ciphertext, wrapped []byte
	e = plain.Use(func(raw []byte) error { ciphertext = payload.Seal(nil, pn, raw, header); return nil })
	if e != nil {
		return zero, e
	}
	digest := sha256.Sum256(ciphertext)
	wrapAAD := append(bytes.Clone(header), digest[:]...)
	secretDEK, e := secret.NewSecretBytes(dek)
	if e != nil {
		return zero, e
	}
	defer secretDEK.Destroy()
	wrapped, e = key.Wrap(ctx, wrapBinding(v, wrapAAD, salt, wn), secretDEK)
	if e != nil {
		return zero, e
	}
	if e = ctx.Err(); e != nil {
		return zero, e
	}
	if len(wrapped) == 0 || len(wrapped) > wm.MaxWrappedBackupDEK {
		return zero, core.ErrRecoveryPackageInvalid
	}
	header = binary.BigEndian.AppendUint32(header, uint32(len(wrapped)))
	return wm.NewConfigBackup(append(append(header, wrapped...), ciphertext...))
}
func (RecoveryCodec) Restore(ctx context.Context, v mpc.BackupIdentity, pkg wm.ConfigBackup, key port.BackupKeyProtector) (secret.SecretBytes, error) {
	var zero secret.SecretBytes
	if ctx == nil || key == nil || key.Ref() != v.Protection || !v.Protection.Valid() {
		return zero, core.ErrRecoveryPackageInvalid
	}
	packet, e := parseBackup(v, pkg)
	if e != nil {
		return zero, e
	}
	salt, wn, pn, wrap, ciphertext := packet.salt, packet.wrapNonce, packet.payloadNonce, packet.wrapped, packet.ciphertext
	digest := sha256.Sum256(ciphertext)
	aad := append(bytes.Clone(packet.header), digest[:]...)
	var plain secret.SecretBytes
	unwrapped, e := key.Unwrap(ctx, wrapBinding(v, aad, salt, wn), wrap)
	if e != nil {
		return zero, e
	}
	defer unwrapped.Destroy()
	e = unwrapped.Use(func(dek []byte) error {
		payload, e := chacha20poly1305.NewX(dek)
		if e != nil {
			return e
		}
		opened, e := payload.Open(nil, pn, ciphertext, packet.header)
		defer clear(opened)
		if e != nil {
			return core.ErrRecoveryPackageInvalid
		}
		plain, e = secret.NewSecretBytes(opened)
		return e
	})
	if e != nil {
		return zero, e
	}
	if e = checkBackupConfig(ctx, v, plain); e != nil {
		plain.Destroy()
		return zero, e
	}
	return plain, nil
}

type backupPacket struct{ header, salt, wrapNonce, payloadNonce, wrapped, ciphertext []byte }

func parseBackup(v mpc.BackupIdentity, pkg wm.ConfigBackup) (out backupPacket, err error) {
	version := pkg.Version()
	header, e := backupHeader(v, version)
	if e != nil {
		return out, e
	}
	raw := pkg.Bytes()
	n := len(header)
	if len(raw) < n+80 || !bytes.Equal(header, raw[:n]) {
		return out, core.ErrRecoveryPackageInvalid
	}
	out.header = raw[:n+80]
	out.salt = raw[n : n+32]
	out.wrapNonce = raw[n+32 : n+56]
	out.payloadNonce = raw[n+56 : n+80]
	data := raw[n+80:]
	length := 48
	if version == 2 {
		if len(data) < 4 {
			return backupPacket{}, core.ErrRecoveryPackageInvalid
		}
		size := binary.BigEndian.Uint32(data[:4])
		if size == 0 || size > wm.MaxWrappedBackupDEK {
			return backupPacket{}, core.ErrRecoveryPackageInvalid
		}
		length = int(size)
		data = data[4:]
	}
	if len(data) <= length+chacha20poly1305.Overhead {
		return backupPacket{}, core.ErrRecoveryPackageInvalid
	}
	out.wrapped = data[:length]
	out.ciphertext = data[length:]
	return out, nil
}

// CheckPackage checks framing and the expected public origin. Full secret
// authentication requires Restore and the approved protector.
func (RecoveryCodec) CheckPackage(v mpc.BackupIdentity, pkg wm.ConfigBackup) error {
	_, e := parseBackup(v, pkg)
	return e
}

func wrapBinding(v mpc.BackupIdentity, aad, salt, nonce []byte) port.BackupWrapContext {
	host := v.Scope.LocalInstance
	if v.Scope.Role == core.RolePolicy {
		host = v.Scope.PolicyInstance
	}
	return port.BackupWrapContext{Environment: v.Scope.Environment, InstanceID: host, Role: v.Scope.Role, WalletID: v.Scope.WalletID, KeyRef: v.Scope.KeyRef, CreationID: v.CreationID, SessionID: v.SessionID, ConfigID: v.ConfigID, AAD: aad, Salt: [32]byte(salt), Nonce: [24]byte(nonce)}
}
