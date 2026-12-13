package evm

import (
	"context"
	"math/big"
	"testing"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	crypto "github.com/ethereum/go-ethereum/crypto"
)

func sdkAssemblyFixture(t *testing.T) (model.TransactionPlan, model.TransactionSignature, *types.Transaction, *big.Int) {
	t.Helper()
	p := sdkUnsignedPlan(t)
	private, e := crypto.HexToECDSA("0000000000000000000000000000000000000000000000000000000000000001")
	if e != nil {
		t.Fatal(e)
	}
	params := p.Parameters()
	params.From = model.NewAddress([20]byte(crypto.PubkeyToAddress(private.PublicKey)))
	f, _ := p.NativeTransfer()
	p, e = model.NewNativeTransferPlan(p.Header(), params, f)
	if e != nil {
		t.Fatal(e)
	}
	tx, id, e := buildUnsignedSDK(p)
	if e != nil {
		t.Fatal(e)
	}
	signer := types.NewLondonSigner(id)
	digest := [32]byte(signer.Hash(tx))
	raw, e := crypto.Sign(digest[:], private)
	if e != nil {
		t.Fatal(e)
	}
	var public [33]byte
	copy(public[:], crypto.CompressPubkey(&private.PublicKey))
	signature, e := model.NewTransactionSignature(p, model.NewSigningDigest(digest), public, [65]byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	signed, e := tx.WithSignature(signer, raw)
	if e != nil {
		t.Fatal(e)
	}
	return p, signature, signed, id
}
func assemblySDKFields(tx *types.Transaction) types.DynamicFeeTx {
	v, r, s := tx.RawSignatureValues()
	return types.DynamicFeeTx{ChainID: new(big.Int).Set(tx.ChainId()), Nonce: tx.Nonce(), Gas: tx.Gas(),
		GasFeeCap: new(big.Int).Set(tx.GasFeeCap()), GasTipCap: new(big.Int).Set(tx.GasTipCap()),
		To: tx.To(), Value: new(big.Int).Set(tx.Value()), Data: append([]byte(nil), tx.Data()...),
		V: new(big.Int).Set(v), R: new(big.Int).Set(r), S: new(big.Int).Set(s)}
}

func TestSignedSDKIndependentlyComparesEveryFieldDespiteValidResigning(t *testing.T) {
	p, signature, original, id := sdkAssemblyFixture(t)
	ctx := context.Background()
	if checkSignedSDK(ctx, p, signature, original, id) != nil || checkEIP1559FieldsSDK(p, original, id) != nil {
		t.Fatal("valid signed baseline rejected")
	}
	private, _ := crypto.HexToECDSA("0000000000000000000000000000000000000000000000000000000000000001")
	mutations := map[string]func(*types.DynamicFeeTx){
		"chain":       func(tx *types.DynamicFeeTx) { tx.ChainID = big.NewInt(2) },
		"nonce":       func(tx *types.DynamicFeeTx) { tx.Nonce++ },
		"gas":         func(tx *types.DynamicFeeTx) { tx.Gas++ },
		"fee":         func(tx *types.DynamicFeeTx) { tx.GasFeeCap.Add(tx.GasFeeCap, big.NewInt(1)) },
		"tip":         func(tx *types.DynamicFeeTx) { tx.GasTipCap.Add(tx.GasTipCap, big.NewInt(1)) },
		"to":          func(tx *types.DynamicFeeTx) { tx.To = &common.Address{7} },
		"value":       func(tx *types.DynamicFeeTx) { tx.Value.Add(tx.Value, big.NewInt(1)) },
		"data":        func(tx *types.DynamicFeeTx) { tx.Data = []byte{1} },
		"access-list": func(tx *types.DynamicFeeTx) { tx.AccessList = types.AccessList{{Address: common.Address{1}}} },
		"creation":    func(tx *types.DynamicFeeTx) { tx.To = nil },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			fields := assemblySDKFields(original)
			mutate(&fields)
			changedSigner := types.NewLondonSigner(fields.ChainID)
			changed, e := types.SignTx(types.NewTx(&fields), changedSigner, private)
			if e != nil {
				t.Fatal(e)
			}
			from, e := types.Sender(changedSigner, changed)
			if e != nil || model.NewAddress([20]byte(from)) != p.Parameters().From {
				t.Fatal("mutation is not validly signed by expected sender", e)
			}
			// Inspect the FIELD guard separately. Failing only a digest/signature
			// check would not demonstrate the independent field comparison.
			if checkEIP1559FieldsSDK(p, changed, fields.ChainID) == nil || checkSignedSDK(ctx, p, signature, changed, fields.ChainID) == nil {
				t.Fatal("mismatched fields accepted")
			}
		})
	}
	if checkSignedSDK(ctx, p, signature, nil, id) == nil || checkSignedSDK(ctx, p, signature, original, nil) == nil || checkSignedSDK(ctx, p, signature, original, big.NewInt(2)) == nil {
		t.Fatal("nil/wrong transaction/signer chain accepted")
	}
	for _, tx := range []*types.Transaction{types.NewTx(&types.LegacyTx{To: original.To()}), types.NewTx(&types.AccessListTx{ChainID: id, To: original.To()})} {
		if checkSignedSDK(ctx, p, signature, tx, id) == nil {
			t.Fatal("non-Type-2 SDK transaction accepted")
		}
	}
}

func TestSignedSDKRechecksScalarsDigestPublicKeyAndSender(t *testing.T) {
	p, signature, original, id := sdkAssemblyFixture(t)
	ctx := context.Background()
	compact, _ := signature.Compact()
	for _, mode := range []string{"r-zero", "r-order", "s-zero", "s-order", "high-s"} {
		t.Run(mode, func(t *testing.T) {
			fields := assemblySDKFields(original)
			sig := compact
			switch mode {
			case "r-zero":
				fields.R = new(big.Int)
			case "r-order":
				fields.R = new(big.Int).Set(crypto.S256().Params().N)
			case "s-zero":
				fields.S = new(big.Int)
			case "s-order":
				fields.S = new(big.Int).Set(crypto.S256().Params().N)
			case "high-s":
				fields.S.Sub(crypto.S256().Params().N, fields.S)
				fields.V.Xor(fields.V, big.NewInt(1))
			}
			fields.R.FillBytes(sig[:32])
			fields.S.FillBytes(sig[32:64])
			sig[64] = byte(fields.V.Uint64())
			// Keep the snapshot's R/S/parity equal to the transaction, so the
			// actual Sender rule must reject invalid scalars and high-S.
			forged, e := model.NewTransactionSignature(p, signature.SigningDigest(), signature.PublicKey(), sig)
			if e != nil {
				t.Fatal(e)
			}
			if checkSignedSDK(ctx, p, forged, types.NewTx(&fields), id) == nil {
				t.Fatal("invalid matching scalar snapshot accepted")
			}
		})
	}
	for _, mode := range []string{"v", "r", "s"} {
		fields := assemblySDKFields(original)
		switch mode {
		case "v":
			fields.V.Xor(fields.V, big.NewInt(1))
		case "r":
			fields.R.Add(fields.R, big.NewInt(1))
		case "s":
			fields.S.Add(fields.S, big.NewInt(1))
		}
		if checkSignedSDK(ctx, p, signature, types.NewTx(&fields), id) == nil {
			t.Fatal("signature slot mismatch accepted", mode)
		}
	}
	digest, _ := signature.SigningDigest().Bytes32()
	digest[0] ^= 1
	wrongDigest, _ := model.NewTransactionSignature(p, model.NewSigningDigest(digest), signature.PublicKey(), compact)
	if checkSignedSDK(ctx, p, wrongDigest, original, id) == nil {
		t.Fatal("wrong signing digest accepted")
	}
	public := signature.PublicKey()
	public[0] ^= 1
	wrongPublic, _ := model.NewTransactionSignature(p, signature.SigningDigest(), public, compact)
	if checkSignedSDK(ctx, p, wrongPublic, original, id) == nil {
		t.Fatal("wrong expected public key accepted")
	}
	params := p.Parameters()
	params.From = model.NewAddress([20]byte{9})
	f, _ := p.NativeTransfer()
	wrongPlan, e := model.NewNativeTransferPlan(p.Header(), params, f)
	if e != nil {
		t.Fatal(e)
	}
	wrongFrom, _ := model.NewTransactionSignature(wrongPlan, signature.SigningDigest(), signature.PublicKey(), compact)
	if checkSignedSDK(ctx, wrongPlan, wrongFrom, original, id) == nil {
		t.Fatal("wrong expected From accepted")
	}
}
