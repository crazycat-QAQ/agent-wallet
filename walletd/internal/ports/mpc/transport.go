// Package mpc exposes the authenticated, session-scoped direct connection.
// The coordinator lends round IO only to the active protocol invocation.
package mpc

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
)

type MessageIO interface {
	Send(context.Context, mpcsession.Round, []byte) error
	Receive(context.Context) (mpcsession.Envelope, error)
}
type SessionConnection interface {
	Run(context.Context, Protocol) (Result, error)
	Context() context.Context
	Descriptor() mpcsession.Descriptor
	Close() error
}
type Transport interface {
	Open(context.Context, mpcsession.Descriptor) (SessionConnection, error)
}

// A trusted implementation constructs its fresh handler ONLY inside Execute.
// It returns a digest of verified protocol evidence for a definite result.
// An ordinary error carries no evidence about delivery or safe abort.
type Protocol interface {
	Execute(context.Context, mpcsession.Descriptor, MessageIO) (Result, error)
}
type Result struct {
	State    mpcsession.State
	Evidence identity.MessageDigest
}

func (r Result) Valid() bool {
	return (r.State == mpcsession.Completed || r.State == mpcsession.Aborted) && r.Evidence != (identity.MessageDigest{})
}
