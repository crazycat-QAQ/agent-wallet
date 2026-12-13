package canonicalcbor

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
)

func (c *ManagementCodec) DecodeBindingApplication(raw []byte, draft bool) (q m.BindingApplication, err error) {
	if c.m.validateBounded(raw, MaxPolicyEncodedBytes+4096) != nil || c.m.dec.Unmarshal(raw, &q) != nil {
		return q, core.ErrInvalidMessageEncoding
	}
	encoded, e := c.m.enc.Marshal(q)
	if e != nil || !bytes.Equal(encoded, raw) || q.Version != 1 || !core.ValidToken(q.Environment, core.MaxEnvironmentBytes) || !q.Instance.Valid() || !q.Wallet.Valid() || !q.Operation.Valid() || !core.ValidToken(q.Application, core.MaxIdentifierBytes) {
		return q, core.ErrInvalidArgument
	}
	if draft {
		if q.Type != "agent.binding.draft.v1" || len(q.Manifest) == 0 || len(q.Hash) != 32 || len(q.Public) != 32 || q.Expires <= 0 || q.Recovery == nil {
			return q, core.ErrInvalidArgument
		}
		if r := q.Recovery; *r != (m.BindingRecovery{}) && (!r.ID.Valid() || !r.Source.Valid() || r.Source == q.Instance || r.Target != q.Instance || !core.ValidToken(r.KeyRef, core.MaxIdentifierBytes)) {
			return q, core.ErrInvalidArgument
		}
	} else if q.Type != "agent.binding.read.v1" || q.Manifest != nil || q.Hash != nil || q.Public != nil || q.Expires != 0 || q.Recovery != nil {
		return q, core.ErrInvalidArgument
	}
	return q, nil
}

func (c *ManagementCodec) AgentChallengeHash(environment, instance string, key, nonce []byte, issued, expires int64, app string) ([32]byte, error) {
	domain, purpose := "agent-wallet/agent-discovery/v1", "wallet.discovery"
	if app != "" {
		domain, purpose = "agent-wallet/agent-binding-claim/v1", "binding.claim"
	}
	fields := map[int]any{1: domain, 2: 1, 3: purpose, 4: environment, 5: instance, 6: key, 7: nonce, 8: issued, 9: expires}
	if app != "" {
		fields[10] = app
	}
	raw, e := c.m.enc.Marshal(fields)
	if e != nil {
		return [32]byte{}, e
	}
	return policyDigest(domain, raw), nil
}
