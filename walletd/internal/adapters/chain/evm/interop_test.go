package evm_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	chainapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/chain"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type interopVector struct {
	Name  string
	Input struct {
		Operation, Mnemonic, Passphrase, Path, ChainID, Nonce, GasLimit, MaxFeePerGas, MaxPriorityFeePerGas string
		To, Amount, TokenContract, ContractAddress, NativeValue, Data, DataRepeatHex                        string
		DataRepeatCount                                                                                     int
	}
	Expected struct{ PrivateKey, PublicKey, From, To, Value, Data, UnsignedSerialized, SigningDigest, Signature, RawSignedTransaction, TxHash string }
}

func interopVectors(t testing.TB) []interopVector {
	t.Helper()
	raw, e := os.ReadFile("testdata/interop-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Schema    string
		Reference struct{ Tool, Version string }
		Vectors   []interopVector
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Schema != "walletd/evm-interop/v1" || doc.Reference.Tool != "ethers" || doc.Reference.Version != "6.17.0" || len(doc.Vectors) != 12 {
		t.Fatal("invalid locked external corpus")
	}
	return doc.Vectors
}

// Test-only orchestration over public ports; not an API/approval/key backend.
// Source is a trusted public fixture. Actual encrypted-root signing is separately
// cross-checked against the first three rows in the keyruntime integration test.
type interopPreparation struct {
	kind   model.OperationKind
	source address.Record
	caps   chain.KeyCapabilities
	params model.EIP1559Parameters
	native model.EVMNativeTransferIntent
	token  model.ERC20TransferIntent
	call   model.EVMTrustedContractCallIntent
}

func interopInput(t testing.TB, v interopVector) interopPreparation {
	t.Helper()
	base := nativeInput(t)
	source := base.Source
	i := v.Input
	path, e := wallet.ParseDerivationPath(i.Path)
	if e != nil {
		t.Fatal(e)
	}
	indices, e := path.Indices()
	if e != nil || len(indices) == 0 {
		t.Fatal("invalid fixture path")
	}
	source.Scope.Prefix, e = wallet.ParseDerivationPath(i.Path[:strings.LastIndex(i.Path, "/")])
	if e != nil {
		t.Fatal(e)
	}
	source.Path, source.Index = path, indices[len(indices)-1]
	source.Scope.Selection.Chain.Reference = i.ChainID
	source.Scope.RootIdentityHash = sha256.Sum256([]byte(i.Mnemonic + "|" + i.Passphrase)) // Public fixture identity only, not a DB claim.
	public, e := hex.DecodeString(v.Expected.PublicKey[2:])
	if e != nil || len(public) != 33 {
		t.Fatal("bad external point")
	}
	copy(source.PublicKey[:], public)
	source.NormalizedAddress = v.Expected.From
	number := func(s string) model.Uint256 {
		n, e := model.ParseUint256(s)
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	addr := func(s string) model.Address {
		a, e := model.ParseCanonicalAddress(s)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	n, e := strconv.ParseUint(i.Nonce, 10, 64)
	if e != nil {
		t.Fatal(e)
	}
	nonce, e := model.NewNonce(n)
	if e != nil {
		t.Fatal(e)
	}
	gas, e := model.ParseGasLimit(i.GasLimit)
	if e != nil {
		t.Fatal(e)
	}
	params := model.EIP1559Parameters{From: addr(v.Expected.From), Nonce: nonce, GasLimit: gas, MaxFeePerGas: number(i.MaxFeePerGas), MaxPriorityFeePerGas: number(i.MaxPriorityFeePerGas)}
	fees := model.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: params.MaxFeePerGas, MaxPriorityFeePerGas: params.MaxPriorityFeePerGas}
	scope := model.IntentScope{Selection: source.Scope.Selection, From: source.Ref}
	q := interopPreparation{kind: model.OperationKind(i.Operation), source: source, caps: base.Capabilities, params: params}
	switch q.kind {
	case model.NativeTransfer:
		q.native, e = model.NewEVMNativeTransferIntent(model.NativeTransferFields{Scope: scope, To: addr(i.To), Amount: number(i.Amount), Fees: fees})
	case model.ERC20Transfer:
		q.token, e = model.NewERC20TransferIntent(model.ERC20TransferFields{Scope: scope, To: addr(i.To), TokenContract: addr(i.TokenContract), Amount: number(i.Amount), Fees: fees})
	case model.TrustedContractCall:
		data, err := model.ParseCalldata(v.Expected.Data)
		if err != nil {
			t.Fatal(err)
		}
		q.call, e = model.NewEVMTrustedContractCallIntent(model.TrustedContractCallFields{Scope: scope, ContractAddress: addr(i.ContractAddress), NativeValue: number(i.NativeValue), Calldata: data, Fees: fees})
	default:
		t.Fatal("unknown external branch")
	}
	if e != nil || source.Validate() != nil {
		t.Fatal("invalid fixture preparation", e)
	}
	return q
}
func (q interopPreparation) prepare(ctx context.Context) (model.TransactionPlan, error) {
	catalog, e := chainapp.NewCatalog(adapter.Validator{})
	if e != nil {
		return model.TransactionPlan{}, e
	}
	profile, e := catalog.Resolve(ctx, q.source.Scope.Selection)
	if e != nil {
		return model.TransactionPlan{}, e
	}
	if e = profile.CheckKeyCompatibility(ctx, q.caps, chain.DerivationRequest{Scheme: q.source.Scope.Scheme, Path: q.source.Path.String()}); e != nil {
		return model.TransactionPlan{}, e
	}
	validator := adapter.Validator{}
	switch q.kind {
	case model.NativeTransfer:
		if e = validator.ValidateNative(ctx, q.native); e != nil {
			return model.TransactionPlan{}, e
		}
		return (adapter.NativeTransferCodec{}).Canonicalize(ctx, model.NativeTransferPreparation{Intent: q.native, Source: q.source, Capabilities: q.caps, Parameters: q.params})
	case model.ERC20Transfer:
		if e = validator.ValidateERC20(ctx, q.token); e != nil {
			return model.TransactionPlan{}, e
		}
		return (adapter.ERC20TransferCodec{}).Canonicalize(ctx, model.ERC20TransferPreparation{Intent: q.token, Source: q.source, Capabilities: q.caps, Parameters: q.params})
	case model.TrustedContractCall:
		if e = validator.ValidateTrustedContractCall(ctx, q.call); e != nil {
			return model.TransactionPlan{}, e
		}
		return (adapter.TrustedContractCallCodec{}).Canonicalize(ctx, model.TrustedContractCallPreparation{Intent: q.call, Source: q.source, Capabilities: q.caps, Parameters: q.params})
	}
	return model.TransactionPlan{}, core.ErrInvalidArgument
}
func (q interopPreparation) verify(ctx context.Context, p model.TransactionPlan) error {
	switch q.kind {
	case model.NativeTransfer:
		return (adapter.NativeTransferCodec{}).Verify(ctx, model.NativeTransferPreparation{Intent: q.native, Source: q.source, Capabilities: q.caps, Parameters: q.params}, p)
	case model.ERC20Transfer:
		return (adapter.ERC20TransferCodec{}).Verify(ctx, model.ERC20TransferPreparation{Intent: q.token, Source: q.source, Capabilities: q.caps, Parameters: q.params}, p)
	case model.TrustedContractCall:
		return (adapter.TrustedContractCallCodec{}).Verify(ctx, model.TrustedContractCallPreparation{Intent: q.call, Source: q.source, Capabilities: q.caps, Parameters: q.params}, p)
	}
	return core.ErrInvalidArgument
}
func interopResult(t testing.TB, v interopVector, p model.TransactionPlan) signing.SignatureResult {
	t.Helper()
	r := signing.SignatureResult{Input: signatureInput(t, p), Algorithm: signing.AlgorithmECDSASecp256k1}
	public, _ := hex.DecodeString(v.Expected.PublicKey[2:])
	compact, e := hex.DecodeString(v.Expected.Signature[2:])
	if e != nil || len(compact) != 65 || len(public) != 33 {
		t.Fatal("invalid external signature")
	}
	copy(r.PublicKey[:], public)
	copy(r.Signature[:], compact)
	return r
}
func interopPipeline(t testing.TB, v interopVector) (interopPreparation, model.TransactionPlan, model.UnsignedTransaction, model.TransactionSignature, model.AssembledTransaction, model.SignedPayload) {
	t.Helper()
	ctx := context.Background()
	q := interopInput(t, v)
	p, e := q.prepare(ctx)
	if e != nil || q.verify(ctx, p) != nil {
		t.Fatal("external Intent→Plan failed", e)
	}
	codec, _ := canonicalcbor.NewEVMPlanCodec()
	raw, e := codec.EncodePlan(p)
	if e != nil {
		t.Fatal(e)
	}
	p, e = codec.DecodePlan(raw)
	if e != nil || q.verify(ctx, p) != nil {
		t.Fatal("Plan roundtrip meaning drift", e)
	}
	u, e := (adapter.EIP1559UnsignedCodec{}).BuildUnsigned(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	digest, _ := u.SigningDigest().Bytes32()
	if "0x"+hex.EncodeToString(digest[:]) != v.Expected.SigningDigest {
		t.Fatal("external Signing Digest mismatch")
	}
	sig, e := evmSignatureAdapter(t).AdaptSignature(ctx, p, interopResult(t, v, p))
	if e != nil {
		t.Fatal(e)
	}
	tx, e := evmSignatureAssembler(t).Assemble(ctx, p, sig)
	if e != nil {
		t.Fatal(e)
	}
	output, e := evmSignedPayloadCodec(t).BuildSignedPayload(ctx, p, tx)
	if e != nil {
		t.Fatal(e)
	}
	return q, p, u, sig, tx, output
}

func TestEVMInteropMatchesEthersFromIntentThroughSignedPayload(t *testing.T) {
	for _, v := range interopVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			q, p, _, sig, _, output := interopPipeline(t, v)
			raw, e := output.RawSignedHex()
			hash, he := output.ExpectedTxHash().Hex()
			data, _ := p.Data().Hex()
			to, _ := p.To().Hex()
			value, _ := p.Value().Decimal()
			if e != nil || he != nil || raw != v.Expected.RawSignedTransaction || hash != v.Expected.TxHash || data != v.Expected.Data || to != v.Expected.To || value != v.Expected.Value || q.verify(context.Background(), output.Plan()) != nil {
				t.Fatal("external full-pipeline output mismatch")
			}
			compact, _ := sig.Compact()
			if "0x"+hex.EncodeToString(compact[:]) != v.Expected.Signature {
				t.Fatal("external signature rewritten")
			}
		})
	}
}

func TestEVMInteropRejectsWrongRoutesSourcesAndKeyCapabilities(t *testing.T) {
	mutations := map[string]func(*interopPreparation){
		"namespace":          func(q *interopPreparation) { q.source.Scope.Selection.Chain.Namespace = "example" },
		"implementation":     func(q *interopPreparation) { q.source.Scope.Selection.Profile.ID = "test/unknown/v1" },
		"rules":              func(q *interopPreparation) { q.source.Scope.Selection.Profile.RulesVersion++ },
		"cross-chain":        func(q *interopPreparation) { q.source.Scope.Selection.Chain.Reference = "10" },
		"address-ref":        func(q *interopPreparation) { q.source.Ref.AddressID = "other-address" },
		"source-path":        func(q *interopPreparation) { q.source.Index++ },
		"source-point":       func(q *interopPreparation) { q.source.PublicKey[0] = 4 },
		"source-address":     func(q *interopPreparation) { q.source.NormalizedAddress = "0x1111111111111111111111111111111111111111" },
		"backend":            func(q *interopPreparation) { q.caps.BackendID = "test/other/v1" },
		"algorithm":          func(q *interopPreparation) { q.caps.Signing.Algorithm = "eddsa/ed25519" },
		"curve":              func(q *interopPreparation) { q.caps.Signing.Curve = "ed25519" },
		"public-encoding":    func(q *interopPreparation) { q.caps.Signing.PublicKeyEncoding = "raw/32" },
		"signature-encoding": func(q *interopPreparation) { q.caps.Signing.SignatureEncoding = "rs/64" },
		"message-encoding":   func(q *interopPreparation) { q.caps.Signing.MessageEncoding = "raw/message" },
		"derivation":         func(q *interopPreparation) { q.caps.DerivationScheme = "test/opaque/v1" },
		"hardened":           func(q *interopPreparation) { q.caps.DerivesHardened = false },
		"nonhardened":        func(q *interopPreparation) { q.caps.DerivesNonHardened = false },
		"from":               func(q *interopPreparation) { q.params.From = model.NewAddress([20]byte{9}) },
		"fee-ceiling":        func(q *interopPreparation) { q.params.MaxFeePerGas, _ = model.ParseUint256("3000000000") },
	}
	for _, v := range interopVectors(t)[:3] {
		for name, mutate := range mutations {
			t.Run(v.Name+"/"+name, func(t *testing.T) {
				q := interopInput(t, v)
				mutate(&q)
				p, e := q.prepare(context.Background())
				if e == nil || !reflect.ValueOf(p).IsZero() {
					t.Fatal("invalid input reached a Plan/public signing handoff", e)
				}
			})
		}
	}
}

func interopChangedPlan(t testing.TB, p model.TransactionPlan, field int) model.TransactionPlan {
	t.Helper()
	h, params := p.Header(), p.Parameters()
	switch field {
	case 0:
		h.Binding.Wallet.InstanceID = "other-instance"
	case 1:
		h.Binding.Wallet.WalletID = "other-wallet"
	case 2:
		h.Binding.AddressID = "other-address"
	case 3:
		h.Binding.KeyRef = "other-key"
	case 4:
		h.Binding.BackendID = "other/backend/v1"
	case 5:
		h.Binding.DerivationPath = "m/1"
	case 6:
		h.Binding.RootIdentityHash[31] ^= 1
	case 7:
		params.From = model.NewAddress([20]byte{9})
	case 8:
		params.Nonce, _ = model.NewNonce(99)
	case 9:
		params.GasLimit, _ = model.NewGasLimit(100001)
	case 10:
		params.MaxFeePerGas, _ = model.ParseUint256("2000000001")
	case 11:
		params.MaxPriorityFeePerGas, _ = model.ParseUint256("1000000001")
	case 12:
		h.Binding.Selection.Chain.Reference = "10"
	}
	if field <= 12 {
		return signaturePlan(t, p, h, params)
	}
	var out model.TransactionPlan
	var e error
	value, _ := model.ParseUint256("43")
	switch p.OperationKind() {
	case model.NativeTransfer:
		f, _ := p.NativeTransfer()
		if field == 13 {
			f.To = model.NewAddress([20]byte{9})
		} else {
			f.Amount = value
		}
		out, e = model.NewNativeTransferPlan(h, params, f)
	case model.ERC20Transfer:
		f, _ := p.ERC20Transfer()
		if field == 13 {
			f.TokenContract = model.NewAddress([20]byte{9})
		} else {
			f.Amount = value
		}
		out, e = model.NewERC20TransferPlan(h, params, f)
	case model.TrustedContractCall:
		f, _ := p.TrustedContractCall()
		if field == 13 {
			f.ContractAddress = model.NewAddress([20]byte{9})
		} else {
			f.NativeValue = value
		}
		out, e = model.NewTrustedContractCallPlan(h, params, f)
	}
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func TestEVMInteropMutationsCannotReuseAnyStageOfTheOriginalSignedFlow(t *testing.T) {
	ctx := context.Background()
	wire, _ := canonicalcbor.NewEVMPlanCodec()
	for _, v := range interopVectors(t)[:3] {
		t.Run(v.Name, func(t *testing.T) {
			q, p, u, sig, tx, output := interopPipeline(t, v)
			original, _ := wire.HashPlan(p)
			for field := range 15 {
				changed := interopChangedPlan(t, p, field)
				hash, e := wire.HashPlan(changed)
				if e != nil || hash == original {
					t.Fatal("mutation did not change full business commitment", field, e)
				}
				if q.verify(ctx, changed) == nil || (adapter.EIP1559UnsignedCodec{}).VerifyUnsigned(ctx, changed, u) == nil {
					t.Fatal("mutation crossed Intent/unsigned boundary", field)
				}
				if addr, e := evmSignatureAdapter(t).RecoverSender(ctx, changed, sig); e == nil || addr != (model.Address{}) {
					t.Fatal("mutation crossed signature boundary", field)
				}
				if evmSignatureAssembler(t).Verify(ctx, changed, tx) == nil || evmSignedPayloadCodec(t).VerifySignedPayload(ctx, changed, output) == nil {
					t.Fatal("mutation crossed assembled/output boundary", field)
				}
			}
			raw, _ := tx.Bytes()
			for _, index := range []int{0, 1, len(raw) / 3, len(raw) / 2, len(raw) - 1} {
				bad := append([]byte(nil), raw...)
				bad[index] ^= 1
				forged, e := model.NewAssembledTransaction(sig, bad)
				if e != nil {
					continue
				}
				payload, _ := model.NewSignedPayload(forged, output.ExpectedTxHash())
				if evmSignedPayloadCodec(t).VerifySignedPayload(ctx, p, payload) == nil {
					t.Fatal("wire mutation escaped full-flow verification", index)
				}
			}
		})
	}
}
