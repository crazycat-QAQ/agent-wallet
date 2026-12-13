package tauruscmp

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/ethereum/go-ethereum/core/types"
	"math/big"
	"testing"
)

func testMPCPlan(t *testing.T, f *operationFixture) model.TransactionPlan {
	t.Helper()
	input := &f.params.Input
	from, e := (adapter.PublicKeyAddressCodec{}).FromPublicKey(context.Background(), f.params.PublicKey[:])
	if e != nil {
		t.Fatal(e)
	}
	root := wallet.CreationPublic{Root: f.infos[0].RootPublicKey, Chain: f.infos[0].ChainKeyHash}
	header := model.PlanHeader{PlanVersion: 1, ParserVersion: 1, Binding: chain.PlanBinding{Selection: chain.Selection{Chain: chain.Ref{Namespace: model.Namespace, Reference: input.ChainID}, Profile: model.Descriptor().Ref}, Wallet: input.Root.Ref, AddressID: "seven", KeyRef: input.Root.KeyRef, BackendID: input.BackendID, DerivationScheme: model.DerivationScheme, DerivationPath: input.DerivationPath.String(), RootIdentityHash: root.RootIdentityHash()}}
	gas, _ := model.NewGasLimit(21000)
	fee, _ := model.ParseUint256("2000000000")
	tip, _ := model.ParseUint256("1000000000")
	amount, _ := model.ParseUint256("50000000000000000")
	nonce, _ := model.NewNonce(0)
	p, e := model.NewNativeTransferPlan(header, model.EIP1559Parameters{From: from, Nonce: nonce, GasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}, model.NativeTransferPlanFields{To: model.NewAddress([20]byte{9}), Amount: amount})
	if e != nil {
		t.Fatal(e)
	}
	pc, _ := canonicalcbor.NewEVMPlanCodec()
	hash, e := pc.HashPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := (adapter.EIP1559UnsignedCodec{}).BuildSigningDigest(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	input.PlanHash = hash
	input.SigningDigest, _ = digest.Bytes32()
	f.d.Scope.Operation.PlanHash = input.PlanHash
	return p
}
func TestRealCMPChildSignsType2Transfer(t *testing.T) {
	f := newOperationFixture(t)
	p := testMPCPlan(t, f)
	// Independently calculated from the public fixture using Python secp256k1,
	// BIP32 HMAC-SHA512 and legacy Keccak, without Geth or Taurus.
	if got, e := p.Parameters().From.Hex(); e != nil || got != "0x08d27fffb078041dc8adc75112a0137bb416a2f8" {
		t.Fatal("child address differs from public reference", e)
	}
	ctx := context.Background()
	pc, _ := canonicalcbor.NewEVMPlanCodec()
	s, e := adapter.NewSignatureAdapter(pc, localhd.Secp256k1Signer{})
	if e != nil {
		t.Fatal(e)
	}
	var results [2]signing.SignatureResult
	errs := exercisePair(t, f.d, func(c context.Context, i int, w mpc.MessageIO) error {
		if e := s.CheckMPCPlan(c, p, f.params.Input, f.params.RootIdentityHash, f.params.PublicKey); e != nil {
			return e
		}
		var e error
		results[i], e = directSign(c, f.d, f.scopes[i].Role, f.params, f.read(i), w, recordedCommit)
		return e
	})
	if errs != [2]error{} || results[0] != results[1] {
		t.Fatal(errs)
	}
	a, _ := adapter.NewSignatureAssembler(s)
	codec, _ := adapter.NewSignedPayloadCodec(a)
	v, e := s.AdaptSignature(ctx, p, results[0])
	if e != nil {
		t.Fatal(e)
	}
	tx, e := a.Assemble(ctx, p, v)
	if e != nil {
		t.Fatal(e)
	}
	payload, e := codec.BuildSignedPayload(ctx, p, tx)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := tx.Bytes()
	defer clear(raw)
	var independent types.Transaction
	if e = independent.UnmarshalBinary(raw); e != nil {
		t.Fatal(e)
	}
	sender, e := types.Sender(types.LatestSignerForChainID(big.NewInt(1)), &independent)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := payload.ExpectedTxHash().Bytes32()
	if hash != [32]byte(independent.Hash()) || model.NewAddress([20]byte(sender)) != p.Parameters().From || independent.Value().String() != "50000000000000000" {
		t.Fatal("wrong hash, sender, or amount")
	}
	bad := results[0]
	bad.Signature[64] ^= 1
	if _, e = s.AdaptSignature(ctx, p, bad); e == nil {
		t.Fatal("accepted wrong recovery parity")
	}
	bad = results[0]
	bad.Input.PlanHash[0] ^= 1
	if _, e = s.AdaptSignature(ctx, p, bad); e == nil {
		t.Fatal("accepted different plan")
	}
	if e = s.CheckMPCPlan(ctx, p, f.params.Input, [32]byte{8}, f.params.PublicKey); e == nil {
		t.Fatal("accepted different root for the same sender")
	}
	if e = s.CheckMPCPlan(ctx, p, f.params.Input, f.params.RootIdentityHash, f.infos[0].RootPublicKey); e == nil {
		t.Fatal("accepted different sender")
	}
}
