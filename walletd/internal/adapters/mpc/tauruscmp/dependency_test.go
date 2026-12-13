package tauruscmp_test

import (
	"testing"

	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// Reject an invalid corruption threshold before spending entropy on Keygen.
func TestPinnedCMPRejectsTwoOfTwoWithThresholdTwo(t *testing.T) {
	start := cmp.Keygen(curve.Secp256k1{}, "party-a", []party.ID{"party-a", "party-b"}, 2, nil)
	if h, err := protocol.NewMultiHandler(start, []byte("dependency-check")); err == nil || h != nil {
		t.Fatal("unexpected acceptance of a threshold equal to the number of parties")
	}
}
