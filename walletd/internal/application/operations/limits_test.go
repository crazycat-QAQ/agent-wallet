package operations

import (
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"testing"
	"time"
)

func TestBudgetsAreIndependentAndReleaseOnReturn(t *testing.T) {
	now := time.Now()
	l := NewLimits(func() time.Time { return now })
	for r := op.Agent; r < op.Resources; r++ {
		var releases []func()
		for range l.budgets[r].active {
			release, e := l.Acquire(r, "W1")
			if e != nil {
				t.Fatal(r, e)
			}
			releases = append(releases, release)
		}
		if _, e := l.Acquire(r, "W1"); !errors.Is(e, core.ErrResourceLimited) {
			t.Fatal(r, e)
		}
		if r == op.Wallet {
			release, e := l.Acquire(r, "W2")
			if e != nil {
				t.Fatal(e)
			}
			release()
		}
		for _, f := range releases {
			f()
		}
		now = now.Add(time.Minute)
	}
}
