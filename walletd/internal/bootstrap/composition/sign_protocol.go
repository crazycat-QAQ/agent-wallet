package composition

import (
	"context"

	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
)

func installSignDigests(keys *keyruntime.KeyRuntime) (func(context.Context, evm.TransactionPlan) ([32]byte, error), func(context.Context, core.WalletRef, identity.MessageDigest, wallet.DerivationPath) ([33]byte, error)) {
	digest := func(ctx context.Context, plan evm.TransactionPlan) ([32]byte, error) {
		value, e := (adapter.EIP1559UnsignedCodec{}).BuildSigningDigest(ctx, plan)
		if e != nil {
			return [32]byte{}, e
		}
		return value.Bytes32()
	}
	public := func(ctx context.Context, ref core.WalletRef, config identity.MessageDigest, path wallet.DerivationPath) ([33]byte, error) {
		var out [33]byte
		e := keys.WithActiveMPCConfig(ctx, ref, config, newEnvelopeCipher(), func(c context.Context, scope mpc.ConfigScope, id identity.MessageDigest, blob secret.SecretBytes) error {
			var err error
			out, err = tauruscmp.DerivePublic(c, scope, blob, id, evm.MPCAllocationPrefix(), path)
			return err
		})
		return out, e
	}
	return digest, public
}

func newMPCSignProtocol(keys *keyruntime.KeyRuntime, node *pairing.TaskParticipant, role core.NodeRole) (mpc.Protocol, error) {
	read := func(ctx context.Context, ref core.WalletRef, id identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
		return keys.WithActiveMPCConfig(ctx, ref, id, newEnvelopeCipher(), use)
	}
	approve := func(ctx context.Context, d m.Descriptor) (mpc.SignParameters, error) {
		return node.SignParameters(ctx, d)
	}
	deliver := func(ctx context.Context, d m.Descriptor, result signing.SignatureResult) error {
		return node.AcceptSignature(ctx, d, result)
	}
	var gate mpc.BeforeSignatureCapable
	if role == core.RolePolicy {
		gate = func(ctx context.Context, d m.Descriptor, input signing.ApprovedSigningInput) (mpc.GateCommit, error) {
			if node == nil || d.Scope.Operation.Kind != m.Sign {
				return mpc.GateCommit{}, core.ErrAuthorizationDenied
			}
			return node.FinalGate(ctx, d, input)
		}
	}
	return tauruscmp.NewDirectSign(role, read, approve, gate, deliver)
}
