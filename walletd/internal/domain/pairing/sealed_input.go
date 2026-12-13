package pairing

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

const SealedTaskDomain = "agent-wallet/owner-wallet-task/sealed/v1"
const SealedTaskBodyType identity.BodyType = "wallet.task.sealed.v1"
const RawRecovery = wm.BackupRaw32

type BackupProtection = wm.BackupProtection
type RecipientRef struct {
	Version uint32
	KeyID   identity.MessageDigest
}
type NodeDelivery struct {
	Recipient  RecipientRef
	Backup     BackupProtection
	CipherHash identity.MessageDigest
}
type TaskDeliveries struct{ Local, Policy NodeDelivery }

func (d TaskDeliveries) For(role core.NodeRole) NodeDelivery {
	if role == core.RolePolicy {
		return d.Policy
	}
	return d.Local
}
func RawBackupProtection(id identity.MessageDigest) BackupProtection {
	return BackupProtection{Provider: RawRecovery, KeyRef: hex.EncodeToString(id[:])}
}
func (d NodeDelivery) valid() bool {
	return d.Recipient.Version > 0 && d.Recipient.KeyID != (identity.MessageDigest{}) && d.Backup.Valid() && d.CipherHash != (identity.MessageDigest{})
}
func (d TaskDeliveries) valid() bool {
	return d.Local.valid() && d.Policy.valid() && d.Local.Backup.IndependentOf(d.Policy.Backup) && d.Local.Recipient.KeyID != d.Policy.Recipient.KeyID
}
func (t OwnerTask) Sealed() bool { return t.Deliveries != (TaskDeliveries{}) }
func (t OwnerTask) BackupFor(role core.NodeRole) BackupProtection {
	if t.Sealed() {
		return t.Deliveries.For(role).Backup
	}
	return RawBackupProtection(t.Protection.For(role).RecoveryID)
}

const SubmitInput = "submit"
const ExportInput = "export"
const ExportBodyType identity.BodyType = "wallet.backup.export.v1"
const MaxSealedInput = 36 + 32 + 16 + 4 + 1024 + 32

func SealedRecipient(box []byte) (RecipientRef, error) {
	return sealedRecipient(box, MaxSealedInput)
}

func ProtectorRecipient(box []byte) (RecipientRef, error) {
	return sealedRecipient(box, 36+32+16+4+2*1024)
}

func sealedRecipient(box []byte, limit int) (RecipientRef, error) {
	if len(box) < 36+32+16+4 || len(box) > limit {
		return RecipientRef{}, core.ErrInvalidMessageEncoding
	}
	p := RecipientRef{binary.BigEndian.Uint32(box[:4]), identity.MessageDigest(box[4:36])}
	if p.Version == 0 || p.KeyID == (identity.MessageDigest{}) {
		return RecipientRef{}, core.ErrInvalidMessageEncoding
	}
	return p, nil
}

// A submit uses the public task hash before inserting the two ciphertext
// commitments. Export uses the hash of the complete, originally signed task.
func InputInfo(t OwnerTask, role core.NodeRole, pin RecipientRef, purpose string, base identity.MessageDigest) ([]byte, error) {
	if !role.Valid() || !t.Protected() || pin.Version == 0 || pin.KeyID == (identity.MessageDigest{}) || base == (identity.MessageDigest{}) || purpose != SubmitInput && purpose != ExportInput {
		return nil, core.ErrScopeMismatch
	}
	device := t.Pair.Devices.Local
	if role == core.RolePolicy {
		device = t.Pair.Devices.Policy
	}
	provider := t.BackupFor(role)
	if !provider.Valid() {
		return nil, core.ErrAuthorizationUnavailable
	}
	b := []byte("agent-wallet/owner-input-hpke/v1\x00")
	for _, v := range []string{purpose, t.Pair.Environment, string(device.Instance), string(role), string(t.Wallet.WalletID), t.Wallet.KeyRef, string(t.ID), provider.Provider, provider.KeyRef} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
	}
	b = append(b, base[:]...)
	b = binary.BigEndian.AppendUint32(b, pin.Version)
	return append(b, pin.KeyID[:]...), nil
}
func ExportHash(taskHash identity.MessageDigest, box []byte) identity.MessageDigest {
	h := sha256.New()
	h.Write([]byte("agent-wallet/owner-backup-export/v1\x00"))
	h.Write(taskHash[:])
	digest := sha256.Sum256(box)
	h.Write(digest[:])
	return identity.MessageDigest(h.Sum(nil))
}

func (t OwnerTask) CheckLocalInput(role core.NodeRole, password, recovery []byte) error {
	if !role.Valid() || !t.Protected() || len(password) == 0 || len(password) > 1024 {
		return core.ErrAuthenticationFailed
	}
	ref := t.BackupFor(role)
	if t.Sealed() {
		if ref.IsRaw32() {
			id, e := RecoveryKeyID(recovery)
			if e != nil || ref != RawBackupProtection(id) {
				return core.ErrAuthenticationFailed
			}
			return nil
		}
		if !ref.Valid() || len(recovery) != 0 {
			return core.ErrAuthenticationFailed
		}
		return nil
	}
	v, e := CommitProtection(password, recovery)
	if e != nil || v != t.Protection.For(role) {
		return core.ErrAuthenticationFailed
	}
	return nil
}
