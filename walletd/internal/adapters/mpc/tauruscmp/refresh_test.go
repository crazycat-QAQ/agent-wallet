package tauruscmp

import (
	"context"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"strings"
	"testing"
	"time"
)

func TestRefreshPreservesAddressesAndStagesOnlyCandidates(t *testing.T) {
	f := newOperationFixture(t)
	old := f.infos[0].ConfigID
	var c2 identity.MessageDigest
	// Stage callbacks retain only public information. The isolated recovery
	// attempt must complete using the two C1 Configs after the C2 shares are gone.
	for _, attempt := range []struct {
		session, refresh string
		grant            byte
		failPolicy       bool
	}{
		{"1", "a", 1, false}, // C1 -> C2
		{"2", "b", 2, false}, // retained C1 -> fresh C3
		{"3", "c", 3, true},  // interrupted write on B
	} {
		now := time.Now()
		sign := f.d
		sign.CreatedAt = identity.MessageTime(now.Add(-time.Second).UnixMilli())
		sign.ExpiresAt = identity.MessageTime(now.Add(3 * time.Minute).UnixMilli())
		d := sign
		d.Scope.SessionID = strings.Repeat(attempt.session, 64)
		d.Scope.Operation = m.OperationContext{Kind: m.Refresh, RefreshSessionID: strings.Repeat(attempt.refresh, 64), OldActiveConfigID: hex.EncodeToString(old[:]), OwnerCommandHash: identity.MessageDigest{attempt.grant}}
		var next [2]mpc.ConfigInfo
		stagedA := make(chan struct{})
		errs := exercisePair(t, d, func(c context.Context, i int, w mpc.MessageIO) error {
			protocol, e := NewRefresh(f.scopes[i].Role, f.read(i), func(_ context.Context, actual m.Descriptor) error {
				if actual != d {
					return core.ErrAuthorizationDenied
				}
				return nil
			}, func(c context.Context, _ m.Descriptor, info mpc.ConfigInfo, blob secret.SecretBytes) error {
				pub, e := DerivePublic(c, f.scopes[i], blob, info.ConfigID, f.params.Prefix, f.params.Input.DerivationPath)
				if e != nil || pub != f.params.PublicKey {
					return core.ErrScopeMismatch
				}
				if _, e = DerivePublic(c, f.scopes[i], blob, old, f.params.Prefix, f.params.Input.DerivationPath); e == nil {
					return core.ErrScopeMismatch
				}
				// Even if a damaged loader labels the candidate as C1, reject it before
				// any sign round can leave this party.
				mislabeled := func(call context.Context, _ core.WalletRef, stale identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
					return use(call, f.scopes[i], stale, blob)
				}
				sig, e := directSign(c, sign, f.scopes[i].Role, f.params, mislabeled, testRoundWire{}, recordedCommit)
				if e != core.ErrScopeMismatch || sig.Signature != ([65]byte{}) {
					return core.ErrSigningInputMismatch
				}
				if i == 1 && attempt.failPolicy {
					select {
					case <-stagedA:
					case <-c.Done():
						return c.Err()
					}
					return core.ErrStorageUnavailable
				}
				next[i] = info
				if i == 0 {
					close(stagedA)
				}
				return nil
			})
			if e != nil {
				return e
			}
			_, e = protocol.Execute(c, d, w)
			return e
		})
		if attempt.failPolicy {
			if errs[1] == nil || next[0].ConfigID == ([32]byte{}) || next[1].ConfigID != ([32]byte{}) {
				t.Fatal("asymmetric staging", errs)
			}
		} else if errs != [2]error{} || next[0].ConfigID != next[1].ConfigID || next[0].ConfigID == old || next[0].ConfigID == c2 || next[0].RootPublicKey != f.infos[0].RootPublicKey || next[0].ChainKeyHash != f.infos[0].ChainKeyHash {
			t.Fatal("refresh", errs)
		} else if c2 == (identity.MessageDigest{}) {
			c2 = next[0].ConfigID
		}
		for i := range f.blobs {
			if _, e := InspectActiveConfig(context.Background(), f.scopes[i], f.blobs[i], old); e != nil {
				t.Fatal("old config damaged", e)
			}
		}
	}
}
