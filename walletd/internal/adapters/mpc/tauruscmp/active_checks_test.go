package tauruscmp

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"testing"
	"time"
)

func TestActiveReaderCannotReportAnUnexecutedSignature(t *testing.T) {
	f := newOperationFixture(t)
	for _, ignoreScope := range []bool{false, true} {
		reader := func(c context.Context, ref core.WalletRef, id identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
			if ignoreScope {
				_ = use(c, f.scopes[1], id, f.blobs[0])
			}
			return nil
		}
		v, e := directSign(context.Background(), f.d, core.RoleLocal, f.params, reader, testRoundWire{}, nil)
		if e == nil || v != (signing.SignatureResult{}) {
			t.Fatal("unverified config source accepted")
		}
	}
	bad := f.params
	bad.RootIdentityHash[0] ^= 1
	v, e := directSign(context.Background(), f.d, core.RoleLocal, bad, f.read(0), testRoundWire{}, nil)
	if e != core.ErrSigningInputMismatch || v != (signing.SignatureResult{}) {
		t.Fatal("accepted different Plan root", e)
	}
	receipt, _ := recordedCommit(context.Background(), f.d, f.params.Input)
	if e := receipt.Validate(f.d, f.params.Input, time.UnixMilli(int64(f.d.ExpiresAt))); e == nil {
		t.Fatal("expired session passed final gate")
	}
	p := f.params.Input
	p.DerivationPath, _ = wallet.ParseDerivationPath("m/0/7'")
	if e := p.ValidateMPC(); e == nil {
		t.Fatal("hardened signing input accepted")
	}
}
