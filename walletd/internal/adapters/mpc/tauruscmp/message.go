package tauruscmp

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strconv"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/fxamacker/cbor/v2"
	"github.com/taurusgroup/multi-party-sig/pkg/hash"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
)

// Taurus uses the ID bytes as a field coordinate. Preserve short product IDs;
// the reserved prefix cannot occur in a walletd token. Long IDs still have a
// fixed-width, nonzero ASCII coordinate strictly below the secp256k1 order.
func coordinate(id string) party.ID {
	if len(id) <= 32 {
		return party.ID(id)
	}
	digest := sha256.Sum256([]byte("agent-wallet/cmp-party/v1\x00" + id))
	return party.ID("~" + base64.RawURLEncoding.EncodeToString(digest[:])[:31])
}

type session struct {
	descriptor     m.Descriptor
	self, other    party.ID
	remote         m.Participant
	protocol       string
	signingBinding [32]byte
}

func newSession(d m.Descriptor, role core.NodeRole) (session, error) {
	if d.Validate() != nil || !role.Valid() || d.Scope.ProtocolID != ProtocolID {
		return session{}, core.ErrScopeMismatch
	}
	own, remote := d.Local, d.Policy
	if role == core.RolePolicy {
		own, remote = remote, own
	}
	s := session{descriptor: d, self: coordinate(own.PartyID), other: coordinate(remote.PartyID), remote: remote}
	if s.self == s.other {
		return session{}, core.ErrScopeMismatch
	}
	switch d.Scope.Operation.Kind {
	case m.Keygen:
		s.protocol = "cmp/keygen-threshold"
	case m.Refresh:
		s.protocol = "cmp/refresh-threshold"
	case m.Sign:
		s.protocol = "cmp/sign"
	default:
		return session{}, core.ErrInvalidArgument
	}
	return s, nil
}

func strictDecoder() cbor.DecMode {
	mode, err := (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden, MaxNestedLevels: 24, MaxMapPairs: 32, MaxArrayElements: 256, FieldNameMatching: cbor.FieldNameMatchingCaseSensitive, ExtraReturnErrors: cbor.ExtraDecErrorUnknownField}).DecMode()
	if err != nil {
		panic("invalid fixed CMP CBOR settings")
	}
	return mode
}

var decoder = strictDecoder()

// The pinned SDK ignores some Message.UnmarshalBinary failures. Decode its
// exact wire struct without dispatching that method; enforce its round trip.
type wireMessage protocol.Message

func (s session) metadata(msg *protocol.Message, from, to party.ID) (m.Round, error) {
	if msg == nil || msg.From != from || (msg.To != "" && msg.To != to) || msg.Protocol != s.protocol ||
		len(msg.SSID) != hash.DigestLengthBytes || len(msg.Data) == 0 || len(msg.Data) > m.MaxPayloadBytes ||
		(len(msg.BroadcastVerification) != 0 && len(msg.BroadcastVerification) != hash.DigestLengthBytes) {
		return m.Round{}, core.ErrScopeMismatch
	}
	n := uint64(msg.RoundNumber)
	// These three pinned CMP protocols emit messages for rounds 2 through 5.
	// Upstream round 0 can carry an error string. Terminate locally and let the
	// original transport close; never relay exception text or infer a safe retry.
	if n < 2 || n > 5 {
		return m.Round{}, core.ErrInvalidTransition
	}
	kind := "direct"
	if msg.Broadcast {
		if msg.To != "" {
			return m.Round{}, core.ErrScopeMismatch
		}
		kind = "broadcast"
	} else if n != 4 && !(s.descriptor.Scope.Operation.Kind == m.Sign && (n == 2 || n == 3)) {
		return m.Round{}, core.ErrScopeMismatch
	}
	return m.Round{Number: n, Type: "cmp." + kind + ".v1", ID: "cmp-" + strconv.FormatUint(n, 10) + "-" + kind, Broadcast: msg.Broadcast}, nil
}
func (s session) outbound(msg *protocol.Message) (m.Round, []byte, error) {
	round, e := s.metadata(msg, s.self, s.other)
	if e != nil {
		return m.Round{}, nil, e
	}
	raw, e := msg.MarshalBinary()
	if e != nil || len(raw) > m.MaxPayloadBytes {
		clear(raw)
		return m.Round{}, nil, core.ErrInvalidMessageEncoding
	}
	return round, raw, nil
}
func (s session) inbound(env m.Envelope) (*protocol.Message, error) {
	if env.Validate() != nil || env.Header.Scope != s.descriptor.Scope || env.Header.Sender != s.remote.Sender() {
		return nil, core.ErrScopeMismatch
	}
	raw := env.PayloadBytes()
	defer clear(raw)
	var msg protocol.Message
	fail := func(e error) (*protocol.Message, error) { clear(msg.Data); return nil, e }
	if decoder.Unmarshal(raw, (*wireMessage)(&msg)) != nil {
		return fail(core.ErrInvalidMessageEncoding)
	}
	round, e := s.metadata(&msg, s.other, s.self)
	if e != nil {
		return fail(e)
	}
	hdr := env.Header
	if round.Number != hdr.Round || round.Type != hdr.MessageType || round.ID != hdr.MessageID || round.Broadcast != hdr.Broadcast {
		return fail(core.ErrScopeMismatch)
	}
	canonical, e := msg.MarshalBinary()
	defer clear(canonical)
	if e != nil || !bytes.Equal(raw, canonical) || preflightProof(msg.Data, s.descriptor.Scope.Operation.Kind, round.Number, round.Broadcast) != nil {
		return fail(core.ErrInvalidMessageEncoding)
	}
	return &msg, nil
}
