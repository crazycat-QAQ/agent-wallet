package evm_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"reflect"
	"sync"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	crypto "github.com/ethereum/go-ethereum/crypto"
)

type assemblyVector struct{ Name, SignatureVector, SignedHex, AlternateSignatureHex, AlternateSignedHex string }

func assemblyVectors(t testing.TB) []assemblyVector {
	t.Helper()
	raw, e := os.ReadFile("testdata/eip1559-assembly-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Schema  string
		Vectors []assemblyVector
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Schema != "walletd/eip1559-assembly/v1" || len(doc.Vectors) != 16 {
		t.Fatal("invalid assembly corpus")
	}
	return doc.Vectors
}
func assemblyCase(t testing.TB, v assemblyVector) (model.TransactionPlan, model.TransactionSignature) {
	t.Helper()
	for _, row := range evmSignatureVectors(t) {
		if row.Name != v.SignatureVector {
			continue
		}
		p, result := signatureCase(t, row)
		signature, e := evmSignatureAdapter(t).AdaptSignature(context.Background(), p, result)
		if e != nil {
			t.Fatal(e)
		}
		return p, signature
	}
	t.Fatal("missing assembly signature fixture")
	return model.TransactionPlan{}, model.TransactionSignature{}
}
func evmSignatureAssembler(t testing.TB) *adapter.SignatureAssembler {
	t.Helper()
	a, e := adapter.NewSignatureAssembler(evmSignatureAdapter(t))
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func requireZeroAssembly(t testing.TB, got model.AssembledTransaction, e error) {
	t.Helper()
	if e == nil || !reflect.ValueOf(got).IsZero() {
		t.Fatal("failure released partial assembled transaction", e)
	}
}

func TestEVMAssemblyMatchesIndependentSignedByteVectors(t *testing.T) {
	a := evmSignatureAssembler(t)
	for _, v := range assemblyVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			p, signature := assemblyCase(t, v)
			got, e := a.Assemble(context.Background(), p, signature)
			if e != nil || a.Verify(context.Background(), p, got) != nil {
				t.Fatal("assembly or reverse verification failed", e)
			}
			encoded, e := got.Bytes()
			if e != nil || hex.EncodeToString(encoded) != v.SignedHex || !got.Plan().Equal(p) {
				t.Fatal("independent encoding/full plan drift", e)
			}
			compact, _ := got.Signature().Compact()
			original, _ := signature.Compact()
			if compact != original || got.Signature().PublicKey() != signature.PublicKey() || got.Signature().SigningDigest() != signature.SigningDigest() {
				t.Fatal("signature snapshot rewritten")
			}
			var decoded types.Transaction
			if e := decoded.UnmarshalBinary(encoded); e != nil {
				t.Fatal(e)
			}
			id, ok := new(big.Int).SetString(p.Header().Binding.Selection.Chain.Reference, 10)
			if !ok {
				t.Fatal("bad test chain")
			}
			sender, e := types.Sender(types.NewLondonSigner(id), &decoded)
			from, _ := p.Parameters().From.Bytes20()
			if e != nil || [20]byte(sender) != from || decoded.Type() != types.DynamicFeeTxType {
				t.Fatal("decoded sender/type drift", e)
			}
			encoded[0] = 0
			again, _ := got.Bytes()
			if again[0] != 2 {
				t.Fatal("borrowed SDK/result buffer")
			}
		})
	}
}

func TestEVMAssemblyRejectsAReplacementValidSignatureForTheSamePlanAndSender(t *testing.T) {
	v := assemblyVectors(t)[0]
	p, signature := assemblyCase(t, v)
	encoded, e := hex.DecodeString(v.AlternateSignedHex)
	if e != nil || len(encoded) == 0 {
		t.Fatal("missing independent alternative signature fixture")
	}
	raw, e := hex.DecodeString(v.AlternateSignatureHex)
	if e != nil || len(raw) != 65 {
		t.Fatal("missing alternate compact signature")
	}
	alternative, e := model.NewTransactionSignature(p, signature.SigningDigest(), signature.PublicKey(), [65]byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	a := evmSignatureAssembler(t)
	// Both signatures are valid for the same Plan/public key. Assembly with the
	// alternate signature itself must work, but its bytes cannot replace the
	// bytes associated with the original exact signature snapshot.
	got, e := a.Assemble(context.Background(), p, alternative)
	if e != nil {
		t.Fatal(e)
	}
	actual, _ := got.Bytes()
	if !bytes.Equal(actual, encoded) {
		t.Fatal("independent alternate encoding differs")
	}
	forged, e := model.NewAssembledTransaction(signature, encoded)
	if e != nil {
		t.Fatal(e)
	}
	if a.Verify(context.Background(), p, forged) == nil {
		t.Fatal("valid replacement signature bypassed exact R/S/parity binding")
	}
}

func TestEVMAssemblyRejectsChangedFieldsTypesUnsignedAndMalformedEncoding(t *testing.T) {
	v := assemblyVectors(t)[0]
	p, signature := assemblyCase(t, v)
	a := evmSignatureAssembler(t)
	base, e := a.Assemble(context.Background(), p, signature)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := base.Bytes()
	var original types.Transaction
	if original.UnmarshalBinary(raw) != nil {
		t.Fatal("invalid assembly fixture")
	}
	id := new(big.Int).Set(original.ChainId())
	private, _ := crypto.HexToECDSA(evmSignatureVectors(t)[0].PrivateScalarHex)
	mutations := map[string]func(*types.DynamicFeeTx){
		"chain":       func(tx *types.DynamicFeeTx) { tx.ChainID = big.NewInt(10) },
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
			tx := types.DynamicFeeTx{ChainID: new(big.Int).Set(id), Nonce: original.Nonce(), Gas: original.Gas(),
				GasFeeCap: new(big.Int).Set(original.GasFeeCap()), GasTipCap: new(big.Int).Set(original.GasTipCap()),
				To: original.To(), Value: new(big.Int).Set(original.Value()), Data: bytes.Clone(original.Data())}
			mutate(&tx)
			// Re-sign with the correct key: a mathematically valid signature from
			// the correct sender must not override mismatched approved fields.
			changed, e := types.SignTx(types.NewTx(&tx), types.NewLondonSigner(tx.ChainID), private)
			if e != nil {
				t.Fatal(e)
			}
			encoded, e := changed.MarshalBinary()
			if e != nil {
				t.Fatal(e)
			}
			forged, e := model.NewAssembledTransaction(signature, encoded)
			if e != nil {
				t.Fatal(e)
			}
			if a.Verify(context.Background(), p, forged) == nil {
				t.Fatal("changed field accepted despite original full Plan")
			}
		})
	}
	u, e := (adapter.EIP1559UnsignedCodec{}).BuildUnsigned(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	unsigned, _ := u.Bytes()
	badNonce := bytes.Clone(raw)
	if raw[0] != 2 || raw[1] != 0xf8 || raw[3] != 1 || raw[4] != 0x80 {
		t.Fatal("unexpected canonical native layout")
	}
	badNonce[4] = 0 // nonminimal integer zero in RLP
	malformed := [][]byte{
		{2, 0xc0}, {2, 0xf8, 0}, {2, 0xff, 255, 255, 255, 255, 255, 255, 255, 255},
		append(bytes.Clone(raw), 0), raw[:len(raw)-1], raw[:len(raw)/2], append(bytes.Clone(raw), raw...), badNonce, unsigned,
	}
	for _, encoded := range malformed {
		forged, e := model.NewAssembledTransaction(signature, encoded)
		if e != nil {
			t.Fatal("bounded Type-2 test shape should construct", e)
		}
		if a.Verify(context.Background(), p, forged) == nil {
			t.Fatal("malformed/noncanonical/unsigned bytes accepted")
		}
	}
	for _, other := range []*types.Transaction{types.NewTx(&types.LegacyTx{To: original.To()}), types.NewTx(&types.AccessListTx{ChainID: id, To: original.To()})} {
		encoded, _ := other.MarshalBinary()
		if _, e := model.NewAssembledTransaction(signature, encoded); e == nil {
			t.Fatal("non-Type-2 envelope accepted")
		}
		encoded = append([]byte{2}, encoded...)
		forged, _ := model.NewAssembledTransaction(signature, encoded)
		if a.Verify(context.Background(), p, forged) == nil {
			t.Fatal("spoofed envelope accepted")
		}
	}
}

func TestEVMAssemblyRejectsCrossPlanBusinessAndSignatureSnapshots(t *testing.T) {
	p, signature := assemblyCase(t, assemblyVectors(t)[0])
	a := evmSignatureAssembler(t)
	base, e := a.Assemble(context.Background(), p, signature)
	if e != nil {
		t.Fatal(e)
	}
	mutations := []func(*model.PlanHeader){
		func(h *model.PlanHeader) { h.Binding.Wallet.InstanceID = "other-instance" },
		func(h *model.PlanHeader) { h.Binding.Wallet.WalletID = "other-wallet" },
		func(h *model.PlanHeader) { h.Binding.AddressID = "other-address" },
		func(h *model.PlanHeader) { h.Binding.KeyRef = "other-key" },
		func(h *model.PlanHeader) { h.Binding.BackendID = "other/backend/v1" },
		func(h *model.PlanHeader) { h.Binding.DerivationPath = "m/1" },
		func(h *model.PlanHeader) { h.Binding.RootIdentityHash[31] ^= 1 },
	}
	for _, mutate := range mutations {
		h := p.Header()
		mutate(&h)
		changed := signaturePlan(t, p, h, p.Parameters())
		got, e := a.Assemble(context.Background(), changed, signature)
		requireZeroAssembly(t, got, e)
		if a.Verify(context.Background(), changed, base) == nil {
			t.Fatal("cross-business snapshot accepted")
		}
	}
	empty, _ := model.NewCalldata(nil)
	call, e := model.NewTrustedContractCallPlan(p.Header(), p.Parameters(), model.TrustedContractCallPlanFields{ContractAddress: p.To(), NativeValue: p.Value(), Data: empty})
	if e != nil {
		t.Fatal(e)
	}
	got, e := a.Assemble(context.Background(), call, signature)
	requireZeroAssembly(t, got, e)
	if a.Verify(context.Background(), call, base) == nil {
		t.Fatal("same wire different operation/accounting accepted")
	}
	compact, _ := signature.Compact()
	digest, _ := signature.SigningDigest().Bytes32()
	for _, mode := range []string{"digest", "public", "signature", "from"} {
		q, public, d, sig := p, signature.PublicKey(), digest, compact
		switch mode {
		case "digest":
			d[0] ^= 1
		case "public":
			public[0] ^= 1
		case "signature":
			sig[64] ^= 1
		case "from":
			params := p.Parameters()
			params.From = model.NewAddress([20]byte{7})
			q = signaturePlan(t, p, p.Header(), params)
		}
		forged, e := model.NewTransactionSignature(q, model.NewSigningDigest(d), public, sig)
		if e != nil {
			t.Fatal(e)
		}
		got, e := a.Assemble(context.Background(), q, forged)
		requireZeroAssembly(t, got, e)
		raw, _ := base.Bytes()
		bad, e := model.NewAssembledTransaction(forged, raw)
		if e != nil {
			t.Fatal(e)
		}
		if a.Verify(context.Background(), q, bad) == nil {
			t.Fatal("forged signature/From/digest accepted", mode)
		}
	}
}

func TestEVMAssemblyRequiresERC20MeaningBeyondHashAndWireValidity(t *testing.T) {
	v := assemblyVectors(t)[1]
	p, signature := assemblyCase(t, v)
	f, _ := p.ERC20Transfer()
	f.Amount, _ = model.ParseUint256("9")
	bad, e := model.NewERC20TransferPlan(p.Header(), p.Parameters(), f)
	if e != nil {
		t.Fatal(e)
	}
	wire, _ := canonicalcbor.NewEVMPlanCodec()
	if _, e := wire.HashPlan(bad); e != nil {
		t.Fatal("negative case must remain structurally hashable", e)
	}
	compact, _ := signature.Compact()
	forged, e := model.NewTransactionSignature(bad, signature.SigningDigest(), signature.PublicKey(), compact)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := hex.DecodeString(v.SignedHex)
	candidate, e := model.NewAssembledTransaction(forged, raw)
	if e != nil {
		t.Fatal(e)
	}
	weak, e := adapter.NewSignatureAssembler(assemblyRecoveryHook{hook: func() (model.Address, error) { return bad.Parameters().From, nil }})
	if e != nil {
		t.Fatal(e)
	}
	for _, a := range []*adapter.SignatureAssembler{evmSignatureAssembler(t), weak} {
		got, e := a.Assemble(context.Background(), bad, forged)
		requireZeroAssembly(t, got, e)
		if a.Verify(context.Background(), bad, candidate) == nil {
			t.Fatal("hashable ERC20 declaration mismatch accepted as valid wire semantics")
		}
	}
}

type assemblyRecoveryHook struct {
	ports.SignatureAdapter
	hook func() (model.Address, error)
}

func (h assemblyRecoveryHook) RecoverSender(context.Context, model.TransactionPlan, model.TransactionSignature) (model.Address, error) {
	return h.hook()
}

func TestEVMAssemblyRejectsNilDependenciesAndLateCancellation(t *testing.T) {
	var typedNil *assemblyRecoveryHook
	for _, dependency := range []ports.SignatureAdapter{nil, typedNil} {
		if a, e := adapter.NewSignatureAssembler(dependency); a != nil || e != core.ErrInvalidArgument {
			t.Fatal("nil dependency accepted")
		}
	}
	p, signature := assemblyCase(t, assemblyVectors(t)[0])
	a := evmSignatureAssembler(t)
	base, e := a.Assemble(context.Background(), p, signature)
	if e != nil {
		t.Fatal(e)
	}
	for _, instance := range []*adapter.SignatureAssembler{nil, {}} {
		got, e := instance.Assemble(context.Background(), p, signature)
		requireZeroAssembly(t, got, e)
		if instance.Verify(context.Background(), p, base) == nil {
			t.Fatal("uninitialized assembler verified")
		}
	}
	got, e := a.Assemble(nil, p, signature)
	requireZeroAssembly(t, got, e)
	if a.Verify(nil, p, base) != core.ErrInvalidArgument {
		t.Fatal("nil verification context accepted")
	}
	if a.Verify(context.Background(), p, model.AssembledTransaction{}) == nil {
		t.Fatal("missing artifact accepted")
	}
	for _, operation := range []string{"assemble", "verify"} {
		ctx, cancel := context.WithCancel(context.Background())
		instance, e := adapter.NewSignatureAssembler(assemblyRecoveryHook{hook: func() (model.Address, error) { cancel(); return p.Parameters().From, nil }})
		if e != nil {
			t.Fatal(e)
		}
		if operation == "assemble" {
			got, e := instance.Assemble(ctx, p, signature)
			requireZeroAssembly(t, got, e)
			if e != context.Canceled {
				t.Fatal("late cancellation ignored", e)
			}
		} else if instance.Verify(ctx, p, base) != context.Canceled {
			t.Fatal("late verifier cancellation ignored")
		}
		cancel()
	}
	wrong, e := adapter.NewSignatureAssembler(assemblyRecoveryHook{hook: func() (model.Address, error) { return model.NewAddress([20]byte{9}), nil }})
	if e != nil {
		t.Fatal(e)
	}
	got, e = wrong.Assemble(context.Background(), p, signature)
	requireZeroAssembly(t, got, e)
}

func TestEVMAssemblyCancellationAtEveryCheckpointAndConcurrentOwnership(t *testing.T) {
	p, signature := assemblyCase(t, assemblyVectors(t)[0])
	a := evmSignatureAssembler(t)
	base, e := a.Assemble(context.Background(), p, signature)
	if e != nil {
		t.Fatal(e)
	}
	for _, operation := range []string{"assemble", "verify"} {
		ctx, cancel := context.WithCancel(context.Background())
		probe := &nativeCancelAt{Context: ctx, cancel: cancel}
		if operation == "assemble" {
			_, e = a.Assemble(probe, p, signature)
		} else {
			e = a.Verify(probe, p, base)
		}
		checks := probe.checks.Load()
		cancel()
		if e != nil || checks == 0 {
			t.Fatal("bad cancellation baseline", e)
		}
		for at := uint32(1); at <= checks; at++ {
			ctx, cancel := context.WithCancel(context.Background())
			probe := &nativeCancelAt{Context: ctx, cancel: cancel, at: at}
			if operation == "assemble" {
				got, e := a.Assemble(probe, p, signature)
				requireZeroAssembly(t, got, e)
				if e != context.Canceled {
					t.Fatalf("assemble checkpoint %d: %v", at, e)
				}
			} else if e := a.Verify(probe, p, base); e != context.Canceled {
				t.Fatalf("verify checkpoint %d: %v", at, e)
			}
			cancel()
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 4 {
				got, e := a.Assemble(context.Background(), p, signature)
				if e != nil {
					t.Error(e)
					return
				}
				raw, _ := got.Bytes()
				raw[0] = 0
				if a.Verify(context.Background(), p, got) != nil || a.Verify(context.Background(), p, base) != nil {
					t.Error("concurrent output alias/state")
					return
				}
			}
		})
	}
	wg.Wait()
}
