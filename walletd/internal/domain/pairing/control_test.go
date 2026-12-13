package pairing

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"testing"
)

func TestPairingCheckpointCountersAndTerminalVersions(t *testing.T) {
	a := fixtureAuthorization()
	old := Session{Authorization: a, State: Created, Version: 1, UpdatedAt: a.IssuedAt}
	next := Checkpoint{Instance: a.Devices.Local.Instance, Session: old, PreviousHash: identity.MessageDigest{1}, RequestHash: identity.MessageDigest{2}, OwnerProofHash: identity.MessageDigest{3}, Kind: AttemptRejected, Rejection: AuthorizationMismatch}
	next.Session.Version++
	next.Session.UpdatedAt++
	next.Session.Attempts = 1
	if e := CheckCheckpointAdvance(old, next); e != nil {
		t.Fatal(e)
	}
	bad := next
	bad.Session.State = Failed
	if CheckCheckpointAdvance(old, bad) == nil {
		t.Fatal("premature failure terminal")
	}
	bad = next
	bad.Session.Attempts = 2
	if CheckCheckpointAdvance(old, bad) == nil {
		t.Fatal("failure counter skipped")
	}
	bad = next
	bad.Kind = OwnerAuthorized
	bad.Rejection = NoRejection
	bad.Session.State = Authorized
	bad.Session.AuthorizationHash = identity.MessageDigest{4}
	if CheckCheckpointAdvance(old, bad) == nil {
		t.Fatal("approval changed failure count")
	}
	bad.Session.Attempts = 0
	if e := CheckCheckpointAdvance(old, bad); e != nil {
		t.Fatal(e)
	}
}
