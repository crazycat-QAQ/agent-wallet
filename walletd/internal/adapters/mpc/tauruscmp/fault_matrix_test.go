package tauruscmp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"strconv"
	"strings"
	"testing"
	"time"
)

type interruptedWire struct {
	mpc.MessageIO
	round         uint64
	after, failed bool
}

func (w *interruptedWire) Send(c context.Context, r m.Round, b []byte) error {
	if r.Number != w.round {
		return w.MessageIO.Send(c, r, b)
	}
	w.failed = true
	if w.after {
		if e := w.MessageIO.Send(c, r, b); e != nil {
			return e
		}
	}
	return core.ErrStorageUnavailable
}
func TestRealCMPDisconnectAtEachRound(t *testing.T) {
	f := newOperationFixture(t)
	for _, kind := range []m.OperationKind{m.Keygen, m.Sign, m.Refresh} {
		for r := uint64(2); r <= 5; r++ {
			for _, after := range []bool{false, true} {
				name := string(kind) + "/" + strconv.FormatUint(r, 10) + "/after-" + strconv.FormatBool(after)
				t.Run(name, func(t *testing.T) {
					d := f.d
					// Each fault is a separate attempt. A long race-instrumented matrix
					// may run beyond the lifetime of its original Config fixture.
					start := time.Now()
					d.CreatedAt = identity.MessageTime(start.Add(-time.Second).UnixMilli())
					d.ExpiresAt = identity.MessageTime(start.Add(3 * time.Minute).UnixMilli())
					sid := sha256.Sum256([]byte(name))
					d.Scope.SessionID = hex.EncodeToString(sid[:])
					switch kind {
					case m.Keygen:
						d.Scope.Operation = m.OperationContext{Kind: m.Keygen, WalletCreationID: "CREATE1", OwnerCommandHash: identity.MessageDigest{1}}
					case m.Refresh:
						d.Scope.Operation = m.OperationContext{Kind: m.Refresh, RefreshSessionID: strings.Repeat("d", 64), OldActiveConfigID: hex.EncodeToString(f.infos[0].ConfigID[:]), OwnerCommandHash: identity.MessageDigest{2}}
					}
					var fault *interruptedWire
					errs := exercisePair(t, d, func(c context.Context, i int, w mpc.MessageIO) error {
						if i == 1 {
							fault = &interruptedWire{MessageIO: w, round: r, after: after}
							w = fault
						}
						stage := func(context.Context, m.Descriptor, mpc.ConfigInfo, secret.SecretBytes) error { return nil }
						var op mpc.Protocol
						var e error
						switch kind {
						case m.Keygen:
							op, e = NewKeygen(f.scopes[i].Role, stage)
						case m.Refresh:
							op, e = NewRefresh(f.scopes[i].Role, f.read(i), func(context.Context, m.Descriptor) error { return nil }, stage)
						case m.Sign:
							v, err := directSign(c, d, f.scopes[i].Role, f.params, f.read(i), w, recordedCommit)
							e = err
							if e != nil && v.Signature != ([65]byte{}) {
								t.Error("failed signer returned signature")
							}
							return e
						}
						if e != nil {
							return e
						}
						result, e := op.Execute(c, d, w)
						if e != nil && result.Valid() {
							t.Error("failed execution returned completion evidence")
						}
						return e
					})
					// After the last frame the peer may already have a complete result.
					if fault == nil || !fault.failed || errs[1] == nil {
						t.Fatal("faulty sender reported success", errs)
					}
				})
			}
		}
	}
}
