package pairing

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"testing"
)

func TestCancellationPhaseNeverReopensAttempt(t *testing.T) {
	for _, s := range []m.State{"", m.Created} {
		if cancellationPhase(s, 10, 9) != "ACCEPTED" || cancellationPhase(s, 10, 10) != "EXPIRED" {
			t.Fatal("unopened authorization deadline", s)
		}
	}
	for _, s := range []m.State{m.Opening, m.Authenticated, m.Running, m.Unknown, m.Completed, m.Aborted} {
		for _, now := range []identity.MessageTime{9, 11} {
			phase := cancellationPhase(s, 10, now)
			if phase != "SIGNING" && phase != "RESULT_UNAVAILABLE" {
				t.Fatal("attempt became eligible for signing again", s, phase)
			}
		}
	}
}
