package wallet

import (
	"crypto/sha256"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"strings"
)

const BackupRaw32 = "raw32"
const BackupAWSKMS = "aws-kms"

// Public provider and immutable key reference from the verified Owner grant.
type BackupProtection struct{ Provider, KeyRef string }

func RawRecoveryID(key []byte) ([32]byte, error) {
	if len(key) != 32 {
		return [32]byte{}, core.ErrInvalidArgument
	}
	h := sha256.New()
	h.Write([]byte("agent-wallet/mpc-recovery-id/v1\x00"))
	h.Write(key)
	return [32]byte(h.Sum(nil)), nil
}
func (b BackupProtection) IsRaw32() bool {
	if b.Provider != BackupRaw32 || len(b.KeyRef) != 64 {
		return false
	}
	raw, e := hex.DecodeString(b.KeyRef)
	return e == nil && hex.EncodeToString(raw) == b.KeyRef && [32]byte(raw) != ([32]byte{})
}
func (b BackupProtection) Valid() bool {
	if b.IsRaw32() {
		return true
	}
	if b.Provider != BackupAWSKMS || len(b.KeyRef) > 512 {
		return false
	}
	a := strings.Split(b.KeyRef, ":")
	if len(a) != 6 || a[0] != "arn" || a[1] == "" || a[2] != "kms" || a[3] == "" || len(a[4]) != 12 || !strings.HasPrefix(a[5], "key/") {
		return false
	}
	for _, v := range a[4] {
		if v < '0' || v > '9' {
			return false
		}
	}
	id := strings.TrimPrefix(a[5], "key/")
	if strings.HasPrefix(id, "mrk-") {
		id = id[4:]
	} else {
		if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
			return false
		}
		id = strings.ReplaceAll(id, "-", "")
	}
	if len(id) != 32 {
		return false
	}
	raw, e := hex.DecodeString(id)
	return e == nil && hex.EncodeToString(raw) == id && (a[1] == "aws" || strings.HasPrefix(a[1], "aws-")) && core.ValidToken(a[1], 32) && core.ValidToken(a[3], 64)

}

// Related AWS multi-Region keys have different regional ARNs but share key
// material. They cannot protect the two parties' independent recovery packages.
func (b BackupProtection) IndependentOf(other BackupProtection) bool {
	if b == other {
		return false
	}
	if b.Provider != BackupAWSKMS || other.Provider != BackupAWSKMS {
		return true
	}
	a := strings.Split(b.KeyRef, ":")
	o := strings.Split(other.KeyRef, ":")
	if len(a) != 6 || len(o) != 6 {
		return false
	}
	return !strings.HasPrefix(a[5], "key/mrk-") || a[1] != o[1] || a[4] != o[4] || a[5] != o[5]
}
