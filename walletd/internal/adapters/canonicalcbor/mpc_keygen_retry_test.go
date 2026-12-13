package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

func TestKeygenRetryIndependentWireAndMutation(t *testing.T) {
	raw, e := os.ReadFile("../../../../protocol/testdata/mpc-session-v1/keygen-retry.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Nomination      string
		NominationHash  string `json:"nomination_hash"`
		Intent, Command string
		IntentHash      string `json:"intent_hash"`
		CommandHash     string `json:"command_hash"`
	}
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	intentWire, _ := hex.DecodeString(v.Intent)
	intent, e := peering.DecodeKeygenRetryIntent(intentWire)
	if e != nil {
		t.Fatal(e)
	}
	hash, e := intent.Hash()
	if e != nil || hex.EncodeToString(hash[:]) != v.IntentHash {
		t.Fatal("grant commitment", e)
	}
	nominationWire, _ := hex.DecodeString(v.Nomination)
	n, e := peering.DecodeKeygenNomination(nominationWire)
	if e != nil || n != intent.Nomination() {
		t.Fatal("nomination", e)
	}
	nh, e := n.Hash()
	if e != nil || hex.EncodeToString(nh[:]) != v.NominationHash {
		t.Fatal("retirement commitment", e)
	}
	wire, _ := hex.DecodeString(v.Command)
	c, _ := NewPeeringCodec()
	command, e := c.DecodePeerCommand(wire)
	if e != nil || command.Action != peering.KeygenReauthorize || !bytes.Equal(command.Payload, intentWire) {
		t.Fatal("outer command", e)
	}
	hash, e = c.HashPeerCommand(command)
	if e != nil || hex.EncodeToString(hash[:]) != v.CommandHash {
		t.Fatal("outer commitment", e)
	}
	for _, bad := range [][]byte{intentWire[:111], intentWire[:112], append(bytes.Clone(intentWire), 0), append(make([]byte, 32), intentWire[32:]...)} {
		if _, e = peering.DecodeKeygenRetryIntent(bad); e == nil {
			t.Fatal("invalid retry intent")
		}
	}
	mutated := bytes.Clone(intentWire)
	mutated[32] ^= 1
	other, e := peering.DecodeKeygenRetryIntent(mutated)
	if e != nil {
		t.Fatal(e)
	}
	otherHash, _ := other.Hash()
	if hex.EncodeToString(otherHash[:]) == v.IntentHash {
		t.Fatal("substituted S2")
	}
}
