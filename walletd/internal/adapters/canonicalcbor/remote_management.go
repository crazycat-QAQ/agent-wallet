package canonicalcbor

import (
	"bytes"
	"strings"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
)

func (c *ManagementCodec) RemoteInputInfo(b m.Body, version uint32, pin identity.MessageDigest) ([]byte, error) {
	return c.InputInfoForRole(b, core.RoleLocal, version, pin)
}
func (c *ManagementCodec) InputInfoForRole(b m.Body, role core.NodeRole, version uint32, pin identity.MessageDigest) ([]byte, error) {
	if !role.Valid() {
		return nil, core.ErrInvalidArgument
	}
	b.InputID = strings.Repeat("0", 64)
	h, e := c.HashManagement(b)
	if e != nil {
		return nil, e
	}
	return c.m.enc.Marshal(map[int]any{1: "agent-wallet/owner-management-input/v1", 2: 1, 3: string(role), 4: h[:], 5: version, 6: pin[:]})
}
func (c *ManagementCodec) DecodeOperationLookup(raw []byte) (m.Body, string, identity.MessageDigest, bool, error) {
	return c.decodeLookup(raw, core.RoleLocal, false)
}
func (c *ManagementCodec) DecodeProtectorLookup(raw []byte, role core.NodeRole) (m.Body, string, identity.MessageDigest, bool, error) {
	return c.decodeLookup(raw, role, true)
}
func (c *ManagementCodec) decodeLookup(raw []byte, role core.NodeRole, protector bool) (m.Body, string, identity.MessageDigest, bool, error) {
	const domain = "agent-wallet/owner-operation-read/v1"
	var v struct {
		Domain   string `cbor:"1,keyasint"`
		Version  uint64 `cbor:"2,keyasint"`
		Role     string `cbor:"3,keyasint"`
		Query    string `cbor:"4,keyasint"`
		Original []byte `cbor:"5,keyasint"`
		Progress bool   `cbor:"6,keyasint,omitempty"`
	}
	if c.m.validateBounded(raw, 9216) == nil && c.m.dec.Unmarshal(raw, &v) == nil && v.Domain == domain && v.Version == 1 && role.Valid() && v.Role == string(role) && core.OperationID(v.Query).Valid() {
		canonical, e := c.m.enc.Marshal(v)
		if e == nil && bytes.Equal(canonical, raw) {
			b, e := c.DecodeManagement(v.Original)
			if e == nil && (protector && (b.Action == m.ChangeProtector || b.Action == m.MPCVerify || b.Action == m.VerifyStored && role == core.RoleLocal) || !protector && m.SealedAction(b.Action) != "") && v.Query != string(b.Operation) {
				return b, v.Query, identity.MessageDigest(auditDigest(domain, raw)), v.Progress, nil
			}
		}
	}
	return m.Body{}, "", identity.MessageDigest{}, false, core.ErrInvalidMessageEncoding
}
