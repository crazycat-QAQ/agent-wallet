package evm_test

import (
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
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	signingports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
	crypto "github.com/ethereum/go-ethereum/crypto"
)

type evmSignatureVector struct {
	Name, UnsignedVector, PrivateScalarHex, TestNonceHex             string
	PublicKeyHex, SignatureHex, Sender, SigningDigestHex, RHex, SHex string
	YParity                                                          byte
}

func evmSignatureVectors(t testing.TB) []evmSignatureVector {
	t.Helper()
	raw, e := os.ReadFile("testdata/eip1559-signature-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Schema  string
		Vectors []evmSignatureVector
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Schema != "walletd/eip1559-signature/v1" || len(doc.Vectors) != 16 {
		t.Fatal("invalid signature corpus")
	}
	return doc.Vectors
}
func signaturePlan(t testing.TB, p model.TransactionPlan, h model.PlanHeader, params model.EIP1559Parameters) model.TransactionPlan {
	t.Helper()
	var out model.TransactionPlan
	var e error
	switch p.OperationKind() {
	case model.NativeTransfer:
		f, _ := p.NativeTransfer()
		out, e = model.NewNativeTransferPlan(h, params, f)
	case model.ERC20Transfer:
		f, _ := p.ERC20Transfer()
		out, e = model.NewERC20TransferPlan(h, params, f)
	case model.TrustedContractCall:
		f, _ := p.TrustedContractCall()
		out, e = model.NewTrustedContractCallPlan(h, params, f)
	default:
		t.Fatal("unknown test branch")
	}
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func signatureInput(t testing.TB, p model.TransactionPlan) signing.ApprovedSigningInput {
	t.Helper()
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		t.Fatal(e)
	}
	hash, e := wire.HashPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := (adapter.EIP1559UnsignedCodec{}).BuildSigningDigest(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	value, _ := digest.Bytes32()
	b := p.Header().Binding
	path, e := wallet.ParseDerivationPath(b.DerivationPath)
	if e != nil {
		t.Fatal(e)
	}
	// Test-only commitments. They do not bypass the production source/Gate.
	return signing.ApprovedSigningInput{Root: wallet.RootKeyBinding{Ref: b.Wallet, KeyRef: b.KeyRef}, BackendID: b.BackendID,
		RequestID: "test-signature-request", PlanHash: [32]byte(hash), SigningDigest: value, DerivationPath: path,
		ChainID: b.Selection.Chain.Reference, AuthorizationKind: signing.AuthorizationAgent,
		RequestProofHash: [32]byte{1}, AuthorizationReceiptHash: [32]byte{2}, ReservationID: "test-reservation"}
}
func signatureCase(t testing.TB, v evmSignatureVector) (model.TransactionPlan, signing.SignatureResult) {
	t.Helper()
	for _, u := range unsignedVectors(t) {
		if u.Name != v.UnsignedVector {
			continue
		}
		p := unsignedVectorPlan(t, u)
		params := p.Parameters()
		var e error
		params.From, e = model.ParseCanonicalAddress(v.Sender)
		if e != nil {
			t.Fatal(e)
		}
		p = signaturePlan(t, p, p.Header(), params)
		key, e := hex.DecodeString(v.PublicKeyHex)
		if e != nil || len(key) != 33 {
			t.Fatal("bad fixture key")
		}
		sig, e := hex.DecodeString(v.SignatureHex)
		if e != nil || len(sig) != 65 {
			t.Fatal("bad fixture signature")
		}
		result := signing.SignatureResult{Input: signatureInput(t, p), Algorithm: signing.AlgorithmECDSASecp256k1}
		copy(result.PublicKey[:], key)
		copy(result.Signature[:], sig)
		return p, result
	}
	t.Fatal("missing unsigned fixture")
	return model.TransactionPlan{}, signing.SignatureResult{}
}
func evmSignatureAdapter(t testing.TB) *adapter.SignatureAdapter {
	t.Helper()
	plans, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		t.Fatal(e)
	}
	a, e := adapter.NewSignatureAdapter(plans, localhd.Secp256k1Signer{})
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func requireZeroSignature(t testing.TB, got model.TransactionSignature, e error) {
	t.Helper()
	if e == nil || !reflect.ValueOf(got).IsZero() {
		t.Fatal("failure released partial signature", e)
	}
}

func TestEVMSignatureMatchesIndependentRsvAndSenderVectors(t *testing.T) {
	a := evmSignatureAdapter(t)
	ctx := context.Background()
	for _, v := range evmSignatureVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			p, result := signatureCase(t, v)
			if hex.EncodeToString(result.Input.SigningDigest[:]) != v.SigningDigestHex {
				t.Fatal("reference digest drift")
			}
			got, e := a.AdaptSignature(ctx, p, result)
			if e != nil {
				t.Fatal(e)
			}
			r, s, parity, e := got.Components()
			if e != nil || hex.EncodeToString(r[:]) != v.RHex || hex.EncodeToString(s[:]) != v.SHex || parity != v.YParity {
				t.Fatal("R/S/yParity adaptation drift")
			}
			compact, e := got.Compact()
			if e != nil || compact != result.Signature || got.PublicKey() != result.PublicKey || !got.Plan().Equal(p) {
				t.Fatal("result ownership/binding lost")
			}
			sender, e := a.RecoverSender(ctx, p, got)
			text, _ := sender.Hex()
			if e != nil || sender != p.Parameters().From || text != v.Sender {
				t.Fatal("sender mismatch", e)
			}
			if v.TestNonceHex == "" {
				private, e := crypto.HexToECDSA(v.PrivateScalarHex)
				if e != nil {
					t.Fatal(e)
				}
				sig, e := crypto.Sign(result.Input.SigningDigest[:], private)
				if e != nil || hex.EncodeToString(sig) != v.SignatureHex {
					t.Fatal("Geth differs from independent RFC6979 answer", e)
				}
			}
		})
	}
}

func TestEVMSignatureRejectsNoncanonicalScalarsRecoveryAndWrongKeys(t *testing.T) {
	p, result := signatureCase(t, evmSignatureVectors(t)[0])
	a := evmSignatureAdapter(t)
	n := crypto.S256().Params().N
	halfPlusOne := new(big.Int).Add(new(big.Int).Rsh(new(big.Int).Set(n), 1), big.NewInt(1))
	mutations := map[string]func(*signing.SignatureResult){
		"r-zero":       func(r *signing.SignatureResult) { clear(r.Signature[:32]) },
		"r-order":      func(r *signing.SignatureResult) { n.FillBytes(r.Signature[:32]) },
		"r-over-order": func(r *signing.SignatureResult) { new(big.Int).Add(n, big.NewInt(1)).FillBytes(r.Signature[:32]) },
		"s-zero":       func(r *signing.SignatureResult) { clear(r.Signature[32:64]) },
		"s-order":      func(r *signing.SignatureResult) { n.FillBytes(r.Signature[32:64]) },
		"s-above-half": func(r *signing.SignatureResult) { halfPlusOne.FillBytes(r.Signature[32:64]) },
		"high-s-equivalent": func(r *signing.SignatureResult) {
			new(big.Int).Sub(n, new(big.Int).SetBytes(r.Signature[32:64])).FillBytes(r.Signature[32:64])
			r.Signature[64] ^= 1
		},
		"flipped-recovery":  func(r *signing.SignatureResult) { r.Signature[64] ^= 1 },
		"wrong-curve-shape": func(r *signing.SignatureResult) { r.PublicKey = [33]byte{4, 1} },
		"invalid-point": func(r *signing.SignatureResult) {
			r.PublicKey = [33]byte{2}
			for i := 1; i < 33; i++ {
				r.PublicKey[i] = 0xff
			}
		},
		"wrong-key": func(r *signing.SignatureResult) {
			r.PublicKey = [33]byte{2}
			key, _ := crypto.HexToECDSA("0000000000000000000000000000000000000000000000000000000000000002")
			copy(r.PublicKey[:], crypto.CompressPubkey(&key.PublicKey))
		},
		"wrong-algorithm": func(r *signing.SignatureResult) { r.Algorithm = "eddsa/ed25519" },
	}
	for _, id := range []byte{2, 3, 27, 28, 35, 37, 255} {
		mutations["invalid-recovery-"+big.NewInt(int64(id)).String()] = func(r *signing.SignatureResult) { r.Signature[64] = id }
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			bad := result
			mutate(&bad)
			got, e := a.AdaptSignature(context.Background(), p, bad)
			requireZeroSignature(t, got, e)
			forged, e := model.NewTransactionSignature(p, model.NewSigningDigest(result.Input.SigningDigest), bad.PublicKey, bad.Signature)
			if e == nil && name != "wrong-algorithm" { // The artifact has a fixed algorithm, no algorithm string to forge.
				address, e := a.RecoverSender(context.Background(), p, forged)
				if e == nil || address != (model.Address{}) {
					t.Fatal("forged public artifact recovered")
				}
			}
		})
	}
	// Both R/S and parity changes make a mathematically equivalent high-S
	// signature. It is rejected rather than silently rewritten to another tx.
	high := result
	mutations["high-s-equivalent"](&high)
	key, e := crypto.SigToPub(result.Input.SigningDigest[:], high.Signature[:])
	if e != nil || string(crypto.CompressPubkey(key)) != string(result.PublicKey[:]) {
		t.Fatal("high-S negative case is not mathematically equivalent", e)
	}
}

func TestEVMSignatureBindsBothCommitmentsAndEveryResultReference(t *testing.T) {
	p, result := signatureCase(t, evmSignatureVectors(t)[0])
	a := evmSignatureAdapter(t)
	mutations := map[string]func(*signing.SignatureResult){
		"instance":      func(r *signing.SignatureResult) { r.Input.Root.Ref.InstanceID = "other-instance" },
		"wallet":        func(r *signing.SignatureResult) { r.Input.Root.Ref.WalletID = "other-wallet" },
		"key":           func(r *signing.SignatureResult) { r.Input.Root.KeyRef = "other-key" },
		"backend":       func(r *signing.SignatureResult) { r.Input.BackendID = "other/backend/v1" },
		"chain":         func(r *signing.SignatureResult) { r.Input.ChainID = "10" },
		"path":          func(r *signing.SignatureResult) { r.Input.DerivationPath, _ = wallet.ParseDerivationPath("m/1") },
		"digest":        func(r *signing.SignatureResult) { r.Input.SigningDigest[0] ^= 1 },
		"plan-hash":     func(r *signing.SignatureResult) { r.Input.PlanHash[0] ^= 1 },
		"missing-proof": func(r *signing.SignatureResult) { r.Input.RequestProofHash = [32]byte{} },
		"mpc-config":    func(r *signing.SignatureResult) { r.Input.ActiveConfigID = "mpc-config" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			bad := result
			mutate(&bad)
			got, e := a.AdaptSignature(context.Background(), p, bad)
			requireZeroSignature(t, got, e)
		})
	}
	artifact, e := a.AdaptSignature(context.Background(), p, result)
	if e != nil {
		t.Fatal(e)
	}
	metadata := []func(*model.PlanHeader){
		func(h *model.PlanHeader) { h.Binding.Wallet.InstanceID = "other-instance" },
		func(h *model.PlanHeader) { h.Binding.Wallet.WalletID = "other-wallet" },
		func(h *model.PlanHeader) { h.Binding.AddressID = "other-address" },
		func(h *model.PlanHeader) { h.Binding.KeyRef = "other-key" },
		func(h *model.PlanHeader) { h.Binding.DerivationPath = "m/1" },
		func(h *model.PlanHeader) { h.Binding.RootIdentityHash[31] ^= 1 },
	}
	for _, mutate := range metadata {
		h := p.Header()
		mutate(&h)
		changed := signaturePlan(t, p, h, p.Parameters())
		digest, e := (adapter.EIP1559UnsignedCodec{}).BuildSigningDigest(context.Background(), changed)
		if e != nil || digest != artifact.SigningDigest() {
			t.Fatal("metadata fixture changed chain digest", e)
		}
		got, e := a.AdaptSignature(context.Background(), changed, result)
		requireZeroSignature(t, got, e)
		if addr, e := a.RecoverSender(context.Background(), changed, artifact); e == nil || addr != (model.Address{}) {
			t.Fatal("cross-binding reuse accepted")
		}
	}
	empty, _ := model.NewCalldata(nil)
	call, e := model.NewTrustedContractCallPlan(p.Header(), p.Parameters(), model.TrustedContractCallPlanFields{ContractAddress: p.To(), NativeValue: p.Value(), Data: empty})
	if e != nil {
		t.Fatal(e)
	}
	got, e := a.AdaptSignature(context.Background(), call, result)
	requireZeroSignature(t, got, e)
	if addr, e := a.RecoverSender(context.Background(), call, artifact); e == nil || addr != (model.Address{}) {
		t.Fatal("wire-equivalent different operation reused signature")
	}
	wrongDigest := result.Input.SigningDigest
	wrongDigest[0] ^= 1
	forged, e := model.NewTransactionSignature(p, model.NewSigningDigest(wrongDigest), result.PublicKey, result.Signature)
	if e != nil {
		t.Fatal(e)
	}
	if addr, e := a.RecoverSender(context.Background(), p, forged); e == nil || addr != (model.Address{}) {
		t.Fatal("forged digest accepted")
	}
	params := p.Parameters()
	params.From = model.NewAddress([20]byte{9})
	otherSender := signaturePlan(t, p, p.Header(), params)
	result.Input = signatureInput(t, otherSender) // A matching hash still cannot change who signed.
	got, e = a.AdaptSignature(context.Background(), otherSender, result)
	requireZeroSignature(t, got, e)
}

func TestEVMSignatureRejectsChangedTransactionEvenWithReboundInput(t *testing.T) {
	p, result := signatureCase(t, evmSignatureVectors(t)[2]) // trusted call
	a := evmSignatureAdapter(t)
	for field := range 8 {
		h, params := p.Header(), p.Parameters()
		f, _ := p.TrustedContractCall()
		switch field {
		case 0:
			h.Binding.Selection.Chain.Reference = "10"
		case 1:
			params.Nonce, _ = model.NewNonce(100)
		case 2:
			params.GasLimit, _ = model.NewGasLimit(100001)
		case 3:
			params.MaxFeePerGas, _ = model.ParseUint256("3000000000")
		case 4:
			params.MaxPriorityFeePerGas, _ = model.ParseUint256("1000000001")
		case 5:
			f.ContractAddress = model.NewAddress([20]byte{9})
		case 6:
			f.NativeValue, _ = model.ParseUint256("1")
		case 7:
			f.Data, _ = model.ParseCalldata("0xdeadbeee")
		}
		changed, e := model.NewTrustedContractCallPlan(h, params, f)
		if e != nil {
			t.Fatal(e)
		}
		bad := result
		bad.Input = signatureInput(t, changed)
		if bad.Input.SigningDigest == result.Input.SigningDigest {
			t.Fatal("test field did not change digest")
		}
		got, e := a.AdaptSignature(context.Background(), changed, bad)
		requireZeroSignature(t, got, e)
	}
	// PlanHash/shape cannot substitute for actual ERC20 ABI/details equivalence.
	token, tr := signatureCase(t, evmSignatureVectors(t)[1])
	f, _ := token.ERC20Transfer()
	f.Amount, _ = model.ParseUint256("9")
	bad, e := model.NewERC20TransferPlan(token.Header(), token.Parameters(), f)
	if e != nil {
		t.Fatal(e)
	}
	plans, _ := canonicalcbor.NewEVMPlanCodec()
	hash, e := plans.HashPlan(bad)
	if e != nil {
		t.Fatal(e)
	}
	tr.Input.PlanHash = [32]byte(hash)
	got, e := a.AdaptSignature(context.Background(), bad, tr)
	requireZeroSignature(t, got, e)
}

type signaturePlanHook struct {
	evmports.PlanCodec
	hook func()
}

func (h signaturePlanHook) HashPlan(p model.TransactionPlan) (chain.PlanHash, error) {
	value, e := h.PlanCodec.HashPlan(p)
	h.hook()
	return value, e
}

type signatureVerifierHook struct {
	signingports.SignatureVerifier
	hook func()
}

func (h signatureVerifierHook) Verify(context.Context, [32]byte, [33]byte, [65]byte) error {
	if h.hook != nil {
		h.hook()
	}
	return nil
}

func TestEVMSignatureDependenciesCancellationAndIndependentSDKRecovery(t *testing.T) {
	plans, _ := canonicalcbor.NewEVMPlanCodec()
	verifier := localhd.Secp256k1Signer{}
	var nilPlans *signaturePlanHook
	var nilVerifier *signatureVerifierHook
	for _, pair := range []struct {
		p evmports.PlanCodec
		v signingports.SignatureVerifier
	}{{nil, verifier}, {nilPlans, verifier}, {plans, nil}, {plans, nilVerifier}} {
		if a, e := adapter.NewSignatureAdapter(pair.p, pair.v); e != core.ErrInvalidArgument || a != nil {
			t.Fatal("nil dependency accepted")
		}
	}
	p, result := signatureCase(t, evmSignatureVectors(t)[0])
	for _, a := range []*adapter.SignatureAdapter{nil, {}} {
		got, e := a.AdaptSignature(context.Background(), p, result)
		requireZeroSignature(t, got, e)
		if addr, e := a.RecoverSender(context.Background(), p, model.TransactionSignature{}); e == nil || addr != (model.Address{}) {
			t.Fatal("zero adapter recovered")
		}
	}
	a := evmSignatureAdapter(t)
	got, e := a.AdaptSignature(nil, p, result)
	requireZeroSignature(t, got, e)
	for _, phase := range []string{"hash", "verify"} {
		ctx, cancel := context.WithCancel(context.Background())
		var codec evmports.PlanCodec = plans
		var check signingports.SignatureVerifier = verifier
		if phase == "hash" {
			codec = signaturePlanHook{plans, cancel}
		} else {
			check = signatureVerifierHook{verifier, cancel}
		}
		instance, e := adapter.NewSignatureAdapter(codec, check)
		if e != nil {
			t.Fatal(e)
		}
		got, e := instance.AdaptSignature(ctx, p, result)
		if e != context.Canceled {
			t.Fatal("dependency success ignored cancellation", e)
		}
		requireZeroSignature(t, got, e)
		cancel()
	}
	// A permissive verifier is only a test dependency. The separate Type-2
	// Sender check still rejects high-S and the wrong recovery bit/public key.
	weak, e := adapter.NewSignatureAdapter(plans, signatureVerifierHook{SignatureVerifier: verifier})
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"high-s", "recovery"} {
		bad := result
		if mode == "recovery" {
			bad.Signature[64] ^= 1
		} else {
			n := crypto.S256().Params().N
			new(big.Int).Sub(n, new(big.Int).SetBytes(bad.Signature[32:64])).FillBytes(bad.Signature[32:64])
			bad.Signature[64] ^= 1
		}
		got, e := weak.AdaptSignature(context.Background(), p, bad)
		requireZeroSignature(t, got, e)
	}
}

func TestEVMSignatureCancellationAtAllChecksAndConcurrentUse(t *testing.T) {
	p, result := signatureCase(t, evmSignatureVectors(t)[0])
	a := evmSignatureAdapter(t)
	artifact, e := a.AdaptSignature(context.Background(), p, result)
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"adapt", "recover"} {
		base, stop := context.WithCancel(context.Background())
		probe := &nativeCancelAt{Context: base, cancel: stop}
		if mode == "adapt" {
			_, e = a.AdaptSignature(probe, p, result)
		} else {
			_, e = a.RecoverSender(probe, p, artifact)
		}
		checks := probe.checks.Load()
		stop()
		if e != nil || checks == 0 {
			t.Fatal("bad cancellation baseline", e)
		}
		for at := uint32(1); at <= checks; at++ {
			base, stop := context.WithCancel(context.Background())
			ctx := &nativeCancelAt{Context: base, cancel: stop, at: at}
			if mode == "adapt" {
				got, e := a.AdaptSignature(ctx, p, result)
				if e != context.Canceled {
					t.Fatalf("adapt cancellation %d: %v", at, e)
				}
				requireZeroSignature(t, got, e)
			} else {
				addr, e := a.RecoverSender(ctx, p, artifact)
				if e != context.Canceled || addr != (model.Address{}) {
					t.Fatalf("recover cancellation %d: %v", at, e)
				}
			}
			stop()
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 4 {
				got, e := a.AdaptSignature(context.Background(), p, result)
				if e != nil {
					t.Error(e)
					return
				}
				addr, e := a.RecoverSender(context.Background(), p, got)
				if e != nil || addr != p.Parameters().From {
					t.Error("concurrent sender drift", e)
					return
				}
			}
		})
	}
	wg.Wait()
}
