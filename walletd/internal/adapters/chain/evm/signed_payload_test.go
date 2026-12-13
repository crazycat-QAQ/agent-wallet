package evm_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"sync"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	crypto "github.com/ethereum/go-ethereum/crypto"
)

type payloadVector struct{ Name, AssemblyVector, ExpectedTxHash, AlternateTxHash string }

func payloadVectors(t testing.TB) []payloadVector {
	t.Helper()
	raw, e := os.ReadFile("testdata/eip1559-payload-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Schema  string
		Vectors []payloadVector
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Schema != "walletd/eip1559-payload/v1" || len(doc.Vectors) != 16 {
		t.Fatal("invalid payload corpus")
	}
	return doc.Vectors
}
func payloadCase(t testing.TB, v payloadVector) (model.TransactionPlan, model.AssembledTransaction) {
	t.Helper()
	for _, row := range assemblyVectors(t) {
		if row.Name != v.AssemblyVector {
			continue
		}
		p, sig := assemblyCase(t, row)
		tx, e := evmSignatureAssembler(t).Assemble(context.Background(), p, sig)
		if e != nil {
			t.Fatal(e)
		}
		return p, tx
	}
	t.Fatal("missing payload assembly fixture")
	return model.TransactionPlan{}, model.AssembledTransaction{}
}
func evmSignedPayloadCodec(t testing.TB) *adapter.SignedPayloadCodec {
	t.Helper()
	c, e := adapter.NewSignedPayloadCodec(evmSignatureAssembler(t))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func requireZeroPayload(t testing.TB, p model.SignedPayload, e error) {
	t.Helper()
	if e == nil || !reflect.ValueOf(p).IsZero() {
		t.Fatal("failure released partial signed payload", e)
	}
}

func TestEVMSignedPayloadMatchesIndependentHashesAndExactSignedBytes(t *testing.T) {
	c := evmSignedPayloadCodec(t)
	ctx := context.Background()
	plans, _ := canonicalcbor.NewEVMPlanCodec()
	for _, v := range payloadVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			p, tx := payloadCase(t, v)
			got, e := c.BuildSignedPayload(ctx, p, tx)
			if e != nil || c.VerifySignedPayload(ctx, p, got) != nil {
				t.Fatal("payload verification failed", e)
			}
			raw, _ := tx.Bytes()
			output, e := got.RawSignedBytes()
			text, he := got.RawSignedHex()
			hash, hhe := got.ExpectedTxHash().Hex()
			if e != nil || he != nil || hhe != nil || !bytes.Equal(raw, output) || text != "0x"+hex.EncodeToString(raw) || hash != v.ExpectedTxHash || !got.Plan().Equal(p) {
				t.Fatal("owned output differs from independent answer")
			}
			expected, _ := got.ExpectedTxHash().Bytes32()
			digest, _ := tx.Signature().SigningDigest().Bytes32()
			planHash, _ := plans.HashPlan(p)
			if expected == digest || expected == [32]byte(planHash) || expected != [32]byte(crypto.Keccak256Hash(raw)) {
				t.Fatal("TxHash confused with another commitment")
			}
			again, e := c.BuildSignedPayload(ctx, p, tx)
			if e != nil || again.ExpectedTxHash() != got.ExpectedTxHash() {
				t.Fatal("repeat output changed", e)
			}
			output[0] = 0
			if c.VerifySignedPayload(ctx, p, got) != nil {
				t.Fatal("output buffer aliased payload")
			}
		})
	}
}

func TestEVMSignedPayloadRejectsForgedHashMalformedBytesAndWeakVerification(t *testing.T) {
	p, tx := payloadCase(t, payloadVectors(t)[0])
	c := evmSignedPayloadCodec(t)
	ctx := context.Background()
	good, e := c.BuildSignedPayload(ctx, p, tx)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := good.RawSignedBytes()
	digest, _ := tx.Signature().SigningDigest().Bytes32()
	plans, _ := canonicalcbor.NewEVMPlanCodec()
	planHash, _ := plans.HashPlan(p)
	changed, _ := good.ExpectedTxHash().Bytes32()
	changed[0] ^= 1
	for _, hash := range [][32]byte{{}, changed, digest, [32]byte(planHash), sha256.Sum256(raw), [32]byte(crypto.Keccak256Hash(raw[1:]))} {
		forged, e := model.NewSignedPayload(tx, model.NewTransactionHash(hash))
		if e != nil {
			t.Fatal(e)
		}
		if c.VerifySignedPayload(ctx, p, forged) == nil {
			t.Fatal("incorrect claimed TxHash accepted")
		}
	}
	weak, e := adapter.NewSignedPayloadCodec(payloadAssemblerHook{verify: func() error { return nil }})
	if e != nil {
		t.Fatal(e)
	}
	mutated := bytes.Clone(raw)
	mutated[len(mutated)-1] ^= 1
	for _, encoded := range [][]byte{{2, 0xc0}, {2, 0xff, 255, 255, 255, 255, 255, 255, 255, 255}, append(bytes.Clone(raw), 0), raw[:len(raw)-1], mutated} {
		bad, e := model.NewAssembledTransaction(tx.Signature(), encoded)
		if e != nil {
			t.Fatal(e)
		}
		for _, codec := range []*adapter.SignedPayloadCodec{c, weak} {
			got, e := codec.BuildSignedPayload(ctx, p, bad)
			requireZeroPayload(t, got, e)
			// A hash that correctly identifies invalid bytes must not make them a
			// valid transaction matching the expected Plan/signature snapshot.
			forged, _ := model.NewSignedPayload(bad, model.NewTransactionHash([32]byte(crypto.Keccak256Hash(encoded))))
			if codec.VerifySignedPayload(ctx, p, forged) == nil {
				t.Fatal("self-consistent invalid bytes/hash accepted")
			}
		}
	}
}

func TestEVMSignedPayloadRetainsBusinessBindingWhenTxHashIsIdentical(t *testing.T) {
	p, tx := payloadCase(t, payloadVectors(t)[0])
	c := evmSignedPayloadCodec(t)
	ctx := context.Background()
	good, e := c.BuildSignedPayload(ctx, p, tx)
	if e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*model.PlanHeader){
		func(h *model.PlanHeader) { h.Binding.Wallet.InstanceID = "other-instance" }, func(h *model.PlanHeader) { h.Binding.Wallet.WalletID = "other-wallet" },
		func(h *model.PlanHeader) { h.Binding.AddressID = "other-address" }, func(h *model.PlanHeader) { h.Binding.KeyRef = "other-key" },
		func(h *model.PlanHeader) { h.Binding.DerivationPath = "m/1" }, func(h *model.PlanHeader) { h.Binding.RootIdentityHash[31] ^= 1 },
	} {
		h := p.Header()
		mutate(&h)
		other := signaturePlan(t, p, h, p.Parameters())
		got, e := c.BuildSignedPayload(ctx, other, tx)
		requireZeroPayload(t, got, e)
		if c.VerifySignedPayload(ctx, other, good) == nil {
			t.Fatal("cross-business output reuse accepted")
		}
	}
	// Two properly rebound public mathematical artifacts may have identical
	// EVM bytes/hash but different operation/accounting and business PlanHash.
	empty, _ := model.NewCalldata(nil)
	call, e := model.NewTrustedContractCallPlan(p.Header(), p.Parameters(), model.TrustedContractCallPlanFields{ContractAddress: p.To(), NativeValue: p.Value(), Data: empty})
	if e != nil {
		t.Fatal(e)
	}
	sig := tx.Signature()
	compact, _ := sig.Compact()
	callSig, _ := model.NewTransactionSignature(call, sig.SigningDigest(), sig.PublicKey(), compact)
	raw, _ := tx.Bytes()
	callTx, _ := model.NewAssembledTransaction(callSig, raw)
	callPayload, e := c.BuildSignedPayload(ctx, call, callTx)
	if e != nil || callPayload.ExpectedTxHash() != good.ExpectedTxHash() {
		t.Fatal("wire-equivalent hash changed", e)
	}
	plans, _ := canonicalcbor.NewEVMPlanCodec()
	a, _ := plans.HashPlan(p)
	b, _ := plans.HashPlan(call)
	if a == b || c.VerifySignedPayload(ctx, p, callPayload) == nil || c.VerifySignedPayload(ctx, call, good) == nil {
		t.Fatal("TxHash treated as business authorization/binding")
	}
}

func TestEVMSignedPayloadAlternativeSignatureHasItsOwnTransactionHash(t *testing.T) {
	v := payloadVectors(t)[0]
	p, tx := payloadCase(t, v)
	row := assemblyVectors(t)[0]
	compact, _ := hex.DecodeString(row.AlternateSignatureHex)
	sig, _ := model.NewTransactionSignature(p, tx.Signature().SigningDigest(), tx.Signature().PublicKey(), [65]byte(compact))
	raw, _ := hex.DecodeString(row.AlternateSignedHex)
	alternative, _ := model.NewAssembledTransaction(sig, raw)
	c := evmSignedPayloadCodec(t)
	a, e := c.BuildSignedPayload(context.Background(), p, tx)
	if e != nil {
		t.Fatal(e)
	}
	b, e := c.BuildSignedPayload(context.Background(), p, alternative)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := b.ExpectedTxHash().Hex()
	if hash != v.AlternateTxHash || a.ExpectedTxHash() == b.ExpectedTxHash() {
		t.Fatal("hash omitted or rewrote signature")
	}
	forged, _ := model.NewSignedPayload(alternative, a.ExpectedTxHash())
	if c.VerifySignedPayload(context.Background(), p, forged) == nil {
		t.Fatal("hash from another valid signature accepted")
	}
}

type payloadAssemblerHook struct {
	ports.SignatureAssembler
	verify func() error
}

func (h payloadAssemblerHook) Verify(context.Context, model.TransactionPlan, model.AssembledTransaction) error {
	return h.verify()
}

func TestEVMSignedPayloadRejectsMissingDependenciesAndLateCancellation(t *testing.T) {
	var typedNil *payloadAssemblerHook
	for _, dependency := range []ports.SignatureAssembler{nil, typedNil} {
		if c, e := adapter.NewSignedPayloadCodec(dependency); c != nil || e != core.ErrInvalidArgument {
			t.Fatal("nil dependency accepted")
		}
	}
	p, tx := payloadCase(t, payloadVectors(t)[0])
	c := evmSignedPayloadCodec(t)
	good, e := c.BuildSignedPayload(context.Background(), p, tx)
	if e != nil {
		t.Fatal(e)
	}
	for _, instance := range []*adapter.SignedPayloadCodec{nil, {}} {
		got, e := instance.BuildSignedPayload(context.Background(), p, tx)
		requireZeroPayload(t, got, e)
		if instance.VerifySignedPayload(context.Background(), p, good) == nil {
			t.Fatal("uninitialized codec verified")
		}
	}
	got, e := c.BuildSignedPayload(nil, p, tx)
	requireZeroPayload(t, got, e)
	got, e = c.BuildSignedPayload(context.Background(), p, model.AssembledTransaction{})
	requireZeroPayload(t, got, e)
	if c.VerifySignedPayload(nil, p, good) == nil || c.VerifySignedPayload(context.Background(), p, model.SignedPayload{}) == nil {
		t.Fatal("nil context/missing payload accepted")
	}
	for _, operation := range []string{"build", "verify"} {
		ctx, cancel := context.WithCancel(context.Background())
		instance, e := adapter.NewSignedPayloadCodec(payloadAssemblerHook{verify: func() error { cancel(); return nil }})
		if e != nil {
			t.Fatal(e)
		}
		if operation == "build" {
			got, e := instance.BuildSignedPayload(ctx, p, tx)
			requireZeroPayload(t, got, e)
			if e != context.Canceled {
				t.Fatal("dependency success ignored cancellation", e)
			}
		} else if instance.VerifySignedPayload(ctx, p, good) != context.Canceled {
			t.Fatal("late verification cancellation ignored")
		}
		cancel()
	}
}

func TestEVMSignedPayloadChecksEveryCancellationPointAndConcurrentCopies(t *testing.T) {
	p, tx := payloadCase(t, payloadVectors(t)[0])
	c := evmSignedPayloadCodec(t)
	good, e := c.BuildSignedPayload(context.Background(), p, tx)
	if e != nil {
		t.Fatal(e)
	}
	for _, operation := range []string{"build", "verify"} {
		ctx, cancel := context.WithCancel(context.Background())
		probe := &nativeCancelAt{Context: ctx, cancel: cancel}
		if operation == "build" {
			_, e = c.BuildSignedPayload(probe, p, tx)
		} else {
			e = c.VerifySignedPayload(probe, p, good)
		}
		checks := probe.checks.Load()
		cancel()
		if e != nil || checks == 0 {
			t.Fatal("bad cancellation baseline", e)
		}
		for at := uint32(1); at <= checks; at++ {
			ctx, cancel := context.WithCancel(context.Background())
			probe := &nativeCancelAt{Context: ctx, cancel: cancel, at: at}
			if operation == "build" {
				got, e := c.BuildSignedPayload(probe, p, tx)
				requireZeroPayload(t, got, e)
				if e != context.Canceled {
					t.Fatalf("build checkpoint %d: %v", at, e)
				}
			} else if e := c.VerifySignedPayload(probe, p, good); e != context.Canceled {
				t.Fatalf("verify checkpoint %d: %v", at, e)
			}
			cancel()
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 3 {
				got, e := c.BuildSignedPayload(context.Background(), p, tx)
				if e != nil {
					t.Error(e)
					return
				}
				raw, _ := got.RawSignedBytes()
				raw[0] = 0
				hash, _ := got.ExpectedTxHash().Bytes32()
				hash[0] ^= 1
				if c.VerifySignedPayload(context.Background(), p, got) != nil || got.ExpectedTxHash() != good.ExpectedTxHash() {
					t.Error("concurrent copy/state drift")
					return
				}
			}
		})
	}
	wg.Wait()
}
