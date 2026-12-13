package evm

import (
	"crypto/sha256"
	"encoding/binary"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

// NonceRequestHash preserves the v13 internal request commitment byte for byte.
// Inputs must first pass Job.ValidateCreate and the selected Plan schema check.
func NonceRequestHash(j model.Job, planVersion uint32) [32]byte {
	b := j.Binding
	raw := []byte("agent-wallet/evm-nonce-request/v1\x00")
	for _, v := range []string{j.Ref.Environment, string(j.Ref.Wallet.InstanceID), string(j.Ref.Wallet.WalletID), j.Ref.RequestID, b.Selection.Chain.Namespace, b.Selection.Chain.Reference, b.Selection.Profile.ID, b.AddressID, b.KeyRef, b.BackendID, b.DerivationScheme, b.DerivationPath, j.Agent.Credential.AgentID} {
		raw = binary.BigEndian.AppendUint64(raw, uint64(len(v)))
		raw = append(raw, v...)
	}
	raw = binary.BigEndian.AppendUint32(raw, b.Selection.Profile.RulesVersion)
	raw = binary.BigEndian.AppendUint32(raw, planVersion)
	raw = binary.BigEndian.AppendUint64(raw, uint64(j.Agent.Credential.CredentialVersion))
	raw = binary.BigEndian.AppendUint64(raw, uint64(j.Agent.BindingVersion))
	raw = append(raw, b.RootIdentityHash[:]...)
	raw = append(raw, j.IntentHash[:]...)
	raw = append(raw, j.Agent.KeyID[:]...)
	return sha256.Sum256(raw)
}
