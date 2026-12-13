package peering

import (
	"strings"
	"testing"
)

func TestPeerControlPairingIDIsNonzeroLowercaseHex(t *testing.T) {
	c := Command{Action: CertificateIssue, Environment: "test", Instance: "local-a", PairingID: strings.Repeat("a", 64), OperationID: "issue", Version: 1}
	if c.Validate() != nil {
		t.Fatal("valid pairing rejected")
	}
	for _, id := range []string{strings.Repeat("0", 64), strings.Repeat("g", 64), strings.Repeat("A", 64), strings.Repeat("a", 63)} {
		c.PairingID = id
		if c.Validate() == nil {
			t.Fatal("malformed PairingID accepted")
		}
	}
}
