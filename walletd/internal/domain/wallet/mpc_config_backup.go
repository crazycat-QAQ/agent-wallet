package wallet

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log/slog"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

const BackupMagic = "walletd/cmp-recovery/v1\x00"
const BackupMagicV2 = "walletd/cmp-recovery/v2\x00"
const MaxWrappedBackupDEK = 6144
const MaxConfigBackupBytes = 32 << 10

// The package repository accepts only the versioned encrypted packet. Secret
// material and the independent offline recovery key never enter this type.
type ConfigBackup struct{ encoded []byte }

func NewConfigBackup(raw []byte) (ConfigBackup, error) {
	if len(raw) < len(BackupMagic)+144 || len(raw) > MaxConfigBackupBytes || (!bytes.HasPrefix(raw, []byte(BackupMagic)) && !bytes.HasPrefix(raw, []byte(BackupMagicV2))) {
		return ConfigBackup{}, core.ErrRecoveryPackageInvalid
	}
	return ConfigBackup{bytes.Clone(raw)}, nil
}
func (p ConfigBackup) Version() uint32 {
	switch {
	case bytes.HasPrefix(p.encoded, []byte(BackupMagicV2)):
		return 2
	case bytes.HasPrefix(p.encoded, []byte(BackupMagic)):
		return 1
	}
	return 0
}
func (p ConfigBackup) Bytes() []byte            { return bytes.Clone(p.encoded) }
func (p ConfigBackup) Hash() [32]byte           { return sha256.Sum256(p.encoded) }
func (p ConfigBackup) Size() int                { return len(p.encoded) }
func (ConfigBackup) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[ENCRYPTED CMP BACKUP]")) }
func (ConfigBackup) LogValue() slog.Value       { return slog.StringValue("[ENCRYPTED CMP BACKUP]") }
