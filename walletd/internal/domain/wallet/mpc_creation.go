package wallet

import "crypto/sha256"

const MPCBackendID = "mpc/taurus-cmp/v1"

// Public ownership remains stable across refresh, which changes ConfigID.
func (p CreationPublic) RootIdentityHash() [32]byte {
	h := sha256.New()
	h.Write([]byte("agent-wallet/cmp-root-identity/v1\x00"))
	h.Write(p.Root[:])
	h.Write(p.Chain[:])
	return [32]byte(h.Sum(nil))
}

// Config and Public are shared. Backup identifies one party's independent package.
type CreationMaterial struct {
	Placement      [32]byte `json:",omitzero"`
	Config, Backup [32]byte
	Public         CreationPublic
}
type CreationPublic struct {
	Root    [33]byte
	Chain   [32]byte
	Parties [2]string
}

func (v CreationMaterial) SameConfig(other CreationMaterial) bool {
	return v.Config != ([32]byte{}) && v.Config == other.Config && v.Public == other.Public
}

// CreationStatement is the local Device-signed payload shared by the receipt
// writer, active-config lookup and recovery evidence checks.
type CreationStatement struct {
	SessionID  string
	Descriptor [32]byte
	Material   CreationMaterial
	Remote     []byte
}
