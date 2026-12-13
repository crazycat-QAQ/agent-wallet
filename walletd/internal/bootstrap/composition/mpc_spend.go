package composition

import (
	"context"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"time"
)

func verifyMPCSpend(keys *keyruntime.KeyRuntime) func(context.Context, core.WalletRef, identity.MessageDigest, evm.TransactionIntent, evm.ConfirmBody) error {
	return func(ctx context.Context, ref core.WalletRef, config identity.MessageDigest, intent evm.TransactionIntent, body evm.ConfirmBody) error {
		binding := body.Plan.Header().Binding
		path, e := wallet.ParseDerivationPath(binding.DerivationPath)
		if e != nil {
			return e
		}
		prefix := evm.MPCAllocationPrefix()
		indices, e := path.Indices()
		if e != nil || len(indices) != prefix.Depth()+1 {
			return core.ErrScopeMismatch
		}
		var pub [33]byte
		e = keys.WithActiveMPCConfig(ctx, ref, config, newEnvelopeCipher(), func(c context.Context, scope mpc.ConfigScope, id identity.MessageDigest, blob secret.SecretBytes) error {
			var err error
			pub, err = tauruscmp.DerivePublic(c, scope, blob, id, prefix, path)
			return err
		})
		if e != nil {
			return e
		}
		sender, e := (adapter.AllocationAddressCodec{}).EncodeAddress(ctx, "secp256k1", "sec1/compressed", pub[:])
		if e != nil {
			return e
		}
		src := address.Record{ConfigID: config, Ref: intent.Scope().From, OperationID: "spend-verification", Scope: address.Scope{Wallet: binding.Wallet, Selection: binding.Selection, KeyRef: binding.KeyRef, RootIdentityHash: binding.RootIdentityHash, BackendID: binding.BackendID, Scheme: binding.DerivationScheme, Prefix: prefix}, Index: indices[len(indices)-1], Path: path, PublicKey: pub, NormalizedAddress: sender, State: address.StateAllocated, Version: 1, CreatedAt: time.Now().UTC()}
		if src.Validate() != nil || src.PlanBinding() != binding {
			return core.ErrScopeMismatch
		}
		caps := evm.MPCKeyCapabilities()
		params := body.Plan.Parameters()
		switch intent.OperationKind() {
		case evm.NativeTransfer:
			v, _ := intent.Native()
			return (adapter.NativeTransferCodec{}).Verify(ctx, evm.NativeTransferPreparation{Intent: v, Source: src, Capabilities: caps, Parameters: params}, body.Plan)
		case evm.ERC20Transfer:
			v, _ := intent.Token()
			return (adapter.ERC20TransferCodec{}).Verify(ctx, evm.ERC20TransferPreparation{Intent: v, Source: src, Capabilities: caps, Parameters: params}, body.Plan)
		case evm.TrustedContractCall:
			v, _ := intent.Contract()
			return (adapter.TrustedContractCallCodec{}).Verify(ctx, evm.TrustedContractCallPreparation{Intent: v, Source: src, Capabilities: caps, Parameters: params}, body.Plan)
		default:
			return core.ErrAuthorizationDenied
		}
	}
}

func quoteMPCSpend(profiles []evm.RPCSettings) func(context.Context, evm.TransactionPlan) (evm.FeeQuote, error) {
	return func(ctx context.Context, p evm.TransactionPlan) (evm.FeeQuote, error) {
		for _, settings := range profiles {
			if settings.Selection != p.Header().Binding.Selection {
				continue
			}
			client, err := adapter.NewReadOnlyRPC(ctx, settings)
			if err != nil {
				return evm.FeeQuote{}, err
			}
			defer client.Close()
			head, err := client.Header(ctx, evm.BlockRequest{Tag: evm.BlockLatest})
			if err != nil {
				return evm.FeeQuote{}, err
			}
			return client.QuoteConfirmedPlan(ctx, p, head.Reference)
		}
		return evm.FeeQuote{}, core.ErrAuthorizationUnavailable
	}
}
func checkCancellation(profiles []evm.RPCSettings) func(context.Context, evm.TransactionPlan, [33]byte, bool) error {
	return func(ctx context.Context, p evm.TransactionPlan, pub [33]byte, checkBalance bool) error {
		sender, e := (adapter.AllocationAddressCodec{}).EncodeAddress(ctx, "secp256k1", "sec1/compressed", pub[:])
		if e != nil {
			return e
		}
		params := p.Parameters()
		from, e := params.From.Hex()
		if e != nil || sender != from || p.To() != params.From || !p.Value().IsZero() || p.Data().Len() != 0 {
			return core.ErrScopeMismatch
		}
		if !checkBalance {
			return nil
		}
		for _, settings := range profiles {
			if settings.Selection != p.Header().Binding.Selection {
				continue
			}
			client, e := adapter.NewReadOnlyRPC(ctx, settings)
			if e != nil {
				return e
			}
			defer client.Close()
			header, e := client.Header(ctx, evm.BlockRequest{Tag: evm.BlockLatest})
			if e != nil {
				return e
			}
			account, e := client.Account(ctx, params.From, header.Reference.Number)
			if e != nil {
				return e
			}
			gas, e := (evm.EIP1559FeeBounds{MaxGasLimit: params.GasLimit, MaxFeePerGas: params.MaxFeePerGas, MaxPriorityFeePerGas: params.MaxPriorityFeePerGas}).MaxNativeFee()
			if e != nil {
				return e
			}
			nonce, _ := params.Nonce.Uint64()
			if account.At != header.Reference || account.ConfirmedNonce > nonce || quota.Compare(account.Balance, gas) < 0 || header.BaseFeePerGas.Validate() != nil || quota.Compare(params.MaxFeePerGas, header.BaseFeePerGas) < 0 {
				return core.ErrAuthorizationDenied
			}
			return nil
		}
		return core.ErrAuthorizationUnavailable
	}
}
