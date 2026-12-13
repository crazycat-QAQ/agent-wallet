package pairing

import (
	"crypto/hmac"
	"crypto/sha256"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

const ProtectedTaskDomain = "agent-wallet/owner-wallet-task/protected/v1"
const ProtectedTaskBodyType identity.BodyType = "wallet.task.protected.v1"

// Both commitments refer to the private input delivered only to this device.
type ProtectionCommitment struct{ RecoveryID, InputMAC identity.MessageDigest }
type TaskProtection struct{ Local, Policy ProtectionCommitment }

func CommitProtection(password, recovery []byte) (ProtectionCommitment, error) {
	if len(password) == 0 || len(password) > 1024 || len(recovery) != 32 {
		return ProtectionCommitment{}, core.ErrInvalidArgument
	}
	id, e := RecoveryKeyID(recovery)
	if e != nil {
		return ProtectionCommitment{}, e
	}
	mac := hmac.New(sha256.New, recovery)
	mac.Write([]byte("agent-wallet/mpc-wallet-password/v1\x00"))
	mac.Write(password)
	return ProtectionCommitment{id, identity.MessageDigest(mac.Sum(nil))}, nil
}
func (t OwnerTask) Protected() bool { return t.Sealed() || t.Protection != (TaskProtection{}) }
func (t OwnerTask) BodyType() identity.BodyType {
	if t.Sealed() {
		return SealedTaskBodyType
	}
	if t.Protected() {
		return ProtectedTaskBodyType
	}
	return TaskBodyType
}
func (t OwnerTask) Domain() string {
	if t.Sealed() {
		return SealedTaskDomain
	}
	if t.Protected() {
		return ProtectedTaskDomain
	}
	return TaskDomain
}
func (p TaskProtection) For(role core.NodeRole) ProtectionCommitment {
	if role == core.RolePolicy {
		return p.Policy
	}
	return p.Local
}
func (p TaskProtection) valid() bool {
	var z identity.MessageDigest
	return p.Local.RecoveryID != z && p.Policy.RecoveryID != z && p.Local.InputMAC != z && p.Policy.InputMAC != z && p.Local.RecoveryID != p.Policy.RecoveryID
}

func RecoveryKeyID(recovery []byte) (identity.MessageDigest, error) {
	return wm.RawRecoveryID(recovery)
}
