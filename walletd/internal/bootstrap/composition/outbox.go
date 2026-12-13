package composition

import (
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/outbox"
	"time"
)

func newEventOutbox() (*outbox.Service, error) {
	return outbox.New(func() time.Time { return time.Now().UTC() }, 30*time.Second)
}
