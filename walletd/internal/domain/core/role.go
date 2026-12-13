package core

import "encoding/hex"

type NodeRole string

const RoleLocal NodeRole = "local"

const RolePolicy NodeRole = "policy"

func (r NodeRole) Valid() bool {
	return r == RoleLocal || r == RolePolicy
}

// IsInstanceRole includes ciphertext storage. Valid retains the two wallet-party roles.
const RoleBackup NodeRole = "backup"

func (r NodeRole) IsInstanceRole() bool { return r.Valid() || r == RoleBackup }

// Destinations are hashes of immutable, installer-pinned remote profiles.
// Empty entries require the legacy local file.
type BackupDestinations struct{ Local, Policy string }

func (p BackupDestinations) For(role NodeRole) string {
	v := p.Local
	if role == RolePolicy {
		v = p.Policy
	}
	if v == "local" {
		return ""
	}
	return v
}
func (p BackupDestinations) Valid() bool {
	for _, v := range []string{p.Local, p.Policy} {
		if v != "" && v != "local" {
			raw, e := hex.DecodeString(v)
			if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != v {
				return false
			}
		}
	}
	return true
}
