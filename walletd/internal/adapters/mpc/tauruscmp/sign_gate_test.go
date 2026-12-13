package tauruscmp

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

type gateWire struct {
	mpc.MessageIO
	state *atomic.Int32
	sends *atomic.Int32
}

func (w gateWire) Send(ctx context.Context, r m.Round, p []byte) error {
	if r.Number == 5 {
		if !r.Broadcast || w.state.Load() != 1 {
			return core.ErrInvalidTransition
		}
		w.sends.Add(1)
	}
	return w.MessageIO.Send(ctx, r, p)
}

type roundEvidence struct{ rounds []uint64 }

func (*roundEvidence) Acquire(op.Resource, string) (func(), error) { return func() {}, nil }
func (r *roundEvidence) RecordSign(e op.SignObservation) {
	if e.Point == op.RoundCompleted {
		r.rounds = append(r.rounds, e.LastRound)
	}
}

func TestPolicyKeepsFinishedAgentSignatureAfterDisconnect(t *testing.T) {
	f := newOperationFixture(t)
	var saved [2]signing.SignatureResult
	errs := exercisePair(t, f.d, func(parent context.Context, i int, wire mpc.MessageIO) error {
		socket, disconnect := context.WithCancel(parent)
		defer disconnect()
		protocol, err := NewDirectSign(f.scopes[i].Role, f.read(i),
			func(context.Context, m.Descriptor) (mpc.SignParameters, error) { return f.params, nil },
			recordedCommit, func(write context.Context, _ m.Descriptor, sig signing.SignatureResult) error {
				if i == 1 {
					// A disconnected after CMP returned the verified signature, before B wrote it.
					disconnect()
					if err := write.Err(); err != nil {
						return err
					}
					deadline, ok := write.Deadline()
					if !ok || time.Until(deadline) > 15*time.Second {
						return core.ErrInvalidTransition
					}
				}
				saved[i] = sig
				return nil
			})
		if err != nil {
			return err
		}
		_, err = protocol.Execute(socket, f.d, wire)
		return err
	})
	if errs != [2]error{} || saved[0].Signature == ([65]byte{}) || saved[0].Signature != saved[1].Signature {
		t.Fatalf("expected both nodes to retain the same completed signature: %v", errs)
	}
}

func TestPolicyGatePrecedesOnlyFinalShare(t *testing.T) {
	for _, mode := range []string{"commit", "reject", "unknown", "wrong-session", "wrong-reservation", "no-receipt"} {
		t.Run(mode, func(t *testing.T) {
			f := newOperationFixture(t)
			var state, sends, calls atomic.Int32
			var delivered atomic.Int32
			var evidence roundEvidence
			gate := func(c context.Context, d m.Descriptor, in signing.ApprovedSigningInput) (mpc.GateCommit, error) {
				calls.Add(1)
				v, e := recordedCommit(c, d, in)
				switch mode {
				case "reject":
					return mpc.GateCommit{}, core.ErrAuthorizationDenied
				case "unknown":
					return mpc.GateCommit{}, core.ErrCommitUnknown
				case "wrong-session":
					v.SessionID = "other"
				case "wrong-reservation":
					v.Input.ReservationID = "other"
				case "no-receipt":
					v.ExposureReceipt = [32]byte{}
				}
				state.Store(1)
				return v, e
			}
			errs := exercisePair(t, f.d, func(c context.Context, i int, w mpc.MessageIO) error {
				if i == 1 {
					c = op.WithSigningTrace(op.With(c, &evidence), core.RolePolicy, f.d.Scope.Operation.RequestID)
					w = gateWire{w, &state, &sends}
				}
				protocol, e := NewDirectSign(f.scopes[i].Role, f.read(i), func(context.Context, m.Descriptor) (mpc.SignParameters, error) { return f.params, nil }, gate, func(context.Context, m.Descriptor, signing.SignatureResult) error { delivered.Add(1); return nil })
				if e != nil {
					return e
				}
				r, e := protocol.Execute(c, f.d, w)
				if e == nil && !r.Valid() {
					return core.ErrInvalidTransition
				}
				return e
			})
			want := []uint64{1, 2, 3, 4}
			if mode == "commit" {
				want = append(want, 5)
			}
			if !slices.Equal(evidence.rounds, want) {
				t.Fatalf("completed policy rounds %v, want %v", evidence.rounds, want)
			}
			if calls.Load() != 1 {
				t.Fatal("unexpected gate calls", calls.Load())
			}
			if mode == "commit" {
				if errs != [2]error{} || sends.Load() != 1 || delivered.Load() != 2 {
					t.Fatal("committed gate", errs, sends.Load(), delivered.Load())
				}
			} else if errs[0] == nil || errs[1] == nil || sends.Load() != 0 || delivered.Load() != 0 {
				t.Fatal("failed gate sent a final share", errs)
			}
		})
	}
}
