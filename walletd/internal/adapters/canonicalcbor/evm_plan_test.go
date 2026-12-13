package canonicalcbor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

type planFixture struct {
	Name  string `json:"name"`
	Input struct {
		Operation, ChainID, Nonce, From, To, Amount, NativeValue, Data, GasLimit, Fee, Tip string
	} `json:"input"`
	CBORHex string `json:"cborHex"`
	HashHex string `json:"hashHex"`
}

func planFixtures(t testing.TB) []planFixture {
	t.Helper()
	var file struct {
		Vectors []planFixture `json:"vectors"`
	}
	data, err := os.ReadFile("testdata/evm-plan-v1/vectors.json")
	if err != nil || json.Unmarshal(data, &file) != nil || len(file.Vectors) != 6 {
		t.Fatal("plan fixture unavailable", err)
	}
	return file.Vectors
}
func newPlanCodec(t testing.TB) *EVMPlanCodec {
	t.Helper()
	c, err := NewEVMPlanCodec()
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func planAmount(t testing.TB, s string) domainevm.Uint256 {
	t.Helper()
	n, err := domainevm.ParseUint256(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
func planFixtureValue(t testing.TB, v planFixture) domainevm.TransactionPlan {
	t.Helper()
	i := v.Input
	address := func(s string) domainevm.Address {
		t.Helper()
		a, e := domainevm.ParseCanonicalAddress(s)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	var nonce uint64
	if json.Unmarshal([]byte(i.Nonce), &nonce) != nil {
		t.Fatal("nonce fixture")
	}
	n, err := domainevm.NewNonce(nonce)
	if err != nil {
		t.Fatal(err)
	}
	gas, err := domainevm.ParseGasLimit(i.GasLimit)
	if err != nil {
		t.Fatal(err)
	}
	h := domainevm.PlanHeader{PlanVersion: 1, ParserVersion: 1, Binding: domainchain.PlanBinding{
		Selection: domainchain.Selection{Chain: domainchain.Ref{Namespace: "eip155", Reference: i.ChainID}, Profile: domainchain.ProfileRef{ID: "evm/eip1559/v1", RulesVersion: 1}},
		Wallet:    domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-A"}, AddressID: "address-1", KeyRef: "root-key-A", BackendID: "local-hd/secp256k1/v1",
		DerivationScheme: "bip32/secp256k1/v1", DerivationPath: "m/44'/60'/0'/0/0", RootIdentityHash: [32]byte{1},
	}}
	p := domainevm.EIP1559Parameters{From: address(i.From), Nonce: n, GasLimit: gas, MaxFeePerGas: planAmount(t, i.Fee), MaxPriorityFeePerGas: planAmount(t, i.Tip)}
	data, err := domainevm.ParseCalldata(i.Data)
	if err != nil {
		t.Fatal(err)
	}
	var plan domainevm.TransactionPlan
	switch domainevm.OperationKind(i.Operation) {
	case domainevm.NativeTransfer:
		plan, err = domainevm.NewNativeTransferPlan(h, p, domainevm.NativeTransferPlanFields{To: address(i.To), Amount: planAmount(t, i.Amount)})
	case domainevm.ERC20Transfer:
		plan, err = domainevm.NewERC20TransferPlan(h, p, domainevm.ERC20TransferPlanFields{TokenContract: address(i.To), Recipient: address("0x" + strings.Repeat("33", 20)), Amount: planAmount(t, i.Amount), Data: data})
	case domainevm.TrustedContractCall:
		plan, err = domainevm.NewTrustedContractCallPlan(h, p, domainevm.TrustedContractCallPlanFields{ContractAddress: address(i.To), NativeValue: planAmount(t, i.NativeValue), Data: data})
	default:
		t.Fatal("bad fixture operation")
	}
	if err != nil {
		t.Fatal(err)
	}
	return plan
}
func planWireTree(t testing.TB, data []byte) referenceMap {
	t.Helper()
	value, err := referenceDecode(data)
	if err != nil {
		t.Fatal(err)
	}
	return value.(referenceMap)
}
func planReferenceBytes(t testing.TB, tree referenceMap) []byte {
	t.Helper()
	encoded, err := referenceEncode(tree)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
func assertBadPlan(t testing.TB, c *EVMPlanCodec, data []byte) {
	t.Helper()
	got, err := c.DecodePlan(data)
	if err != domaincore.ErrInvalidMessageEncoding || !reflect.ValueOf(got).IsZero() {
		t.Fatal("invalid wire released partial plan", err)
	}
}

func TestEVMPlanGoldenVectorsMatchIndependentCBORAndHash(t *testing.T) {
	c := newPlanCodec(t)
	for _, fixture := range planFixtures(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			plan := planFixtureValue(t, fixture)
			encoded, err := c.EncodePlan(plan)
			if err != nil || hex.EncodeToString(encoded) != fixture.CBORHex {
				t.Fatal("independent CBOR answer mismatch", err)
			}
			digest, err := c.HashPlan(plan)
			if err != nil || hex.EncodeToString(digest[:]) != fixture.HashHex {
				t.Fatal("independent SHA256 answer mismatch", err)
			}
			independent := planReferenceBytes(t, planWireTree(t, encoded))
			if !bytes.Equal(independent, encoded) {
				t.Fatal("independent Go CBOR mismatch")
			}
			decoded, err := c.DecodePlan(encoded)
			if err != nil {
				t.Fatal(err)
			}
			again, _ := c.EncodePlan(decoded)
			if !bytes.Equal(again, encoded) {
				t.Fatal("plan changed on round trip")
			}
			input := append(append([]byte(EVMPlanDomain), 0), encoded...)
			if [32]byte(digest) != sha256.Sum256(input) || [32]byte(digest) == sha256.Sum256(encoded) || [32]byte(digest) == sha256.Sum256(append([]byte(EVMPlanDomain), encoded...)) {
				t.Fatal("fixed domain/NUL separation changed")
			}
		})
	}
}

func TestEVMPlanEveryWireFieldRequiredAndNullIsExplicit(t *testing.T) {
	c := newPlanCodec(t)
	for _, fixture := range planFixtures(t)[:3] {
		original, _ := c.EncodePlan(planFixtureValue(t, fixture))
		for _, section := range []uint64{0, 4, 7, 8} {
			tree := planWireTree(t, original)
			fields := tree
			if section != 0 {
				fields = tree[section].(referenceMap)
			}
			for key, value := range fields {
				fresh := planWireTree(t, original)
				target := fresh
				if section != 0 {
					target = fresh[section].(referenceMap)
				}
				delete(target, key)
				assertBadPlan(t, c, planReferenceBytes(t, fresh))
				fresh = planWireTree(t, original)
				target = fresh
				if section != 0 {
					target = fresh[section].(referenceMap)
				}
				if value != nil {
					target[key] = nil
				} else {
					target[key] = []byte{}
				}
				assertBadPlan(t, c, planReferenceBytes(t, fresh))
			}
			fresh := planWireTree(t, original)
			target := fresh
			if section != 0 {
				target = fresh[section].(referenceMap)
			}
			target[99] = uint64(1)
			assertBadPlan(t, c, planReferenceBytes(t, fresh))
		}
	}
}

func TestEVMPlanWireRejectsVersionsTypesCrossBranchAndMalformedEncodings(t *testing.T) {
	c := newPlanCodec(t)
	for _, fixture := range planFixtures(t)[:3] {
		original, _ := c.EncodePlan(planFixtureValue(t, fixture))
		for index, mutate := range []func(referenceMap){
			func(m referenceMap) { m[1] = "walletd/other-plan/v1" },
			func(m referenceMap) { m[2] = uint64(2) }, func(m referenceMap) { m[3] = uint64(2) },
			func(m referenceMap) { m[4].(referenceMap)[1] = "example" },
			func(m referenceMap) { m[4].(referenceMap)[2] = "01" },
			func(m referenceMap) { m[4].(referenceMap)[3] = "evm/unknown/v1" },
			func(m referenceMap) { m[4].(referenceMap)[4] = uint64(1)<<32 + 1 },
			func(m referenceMap) { m[4].(referenceMap)[12] = make([]byte, 31) },
			func(m referenceMap) { m[5] = "unknown" }, func(m referenceMap) { m[6] = "" },
			func(m referenceMap) { m[7].(referenceMap)[1] = uint64(0) },
			func(m referenceMap) { m[7].(referenceMap)[2] = make([]byte, 19) },
			func(m referenceMap) { m[7].(referenceMap)[3] = []byte{} },
			func(m referenceMap) { m[7].(referenceMap)[4] = ^uint64(0) },
			func(m referenceMap) { m[7].(referenceMap)[4] = "0" },
			func(m referenceMap) { m[7].(referenceMap)[5] = "0" },
			func(m referenceMap) { m[7].(referenceMap)[7] = uint64(0) },
			func(m referenceMap) { m[7].(referenceMap)[10] = []any{uint64(1)} },
			func(m referenceMap) { m[8].(referenceMap)[1] = "unknown" },
		} {
			m := planWireTree(t, original)
			mutate(m)
			t.Run(fixture.Name+"-mutation-"+string(rune('A'+index)), func(t *testing.T) { assertBadPlan(t, c, planReferenceBytes(t, m)) })
		}
		assertBadPlan(t, c, append(bytes.Clone(original), 0))
		negative := planWireTree(t, original)
		negative[7].(referenceMap)[4] = int64(-1)
		negativeBytes, err := c.modes.enc.Marshal(negative)
		if err != nil {
			t.Fatal(err)
		}
		assertBadPlan(t, c, negativeBytes)
		for cut := 0; cut < len(original); cut++ {
			assertBadPlan(t, c, original[:cut])
		}
		// Duplicate root key, nonminimal map length and indefinite root map.
		duplicate := append([]byte{0xa9}, original[1:]...)
		duplicate = append(duplicate, 0x02, 0x01)
		assertBadPlan(t, c, duplicate)
		assertBadPlan(t, c, append([]byte{0xb8, 0x08}, original[1:]...))
		indefinite := append([]byte{0xbf}, original[1:]...)
		indefinite = append(indefinite, 0xff)
		assertBadPlan(t, c, indefinite)
		assertBadPlan(t, c, append([]byte{0xc0}, original...))
	}
	for _, data := range [][]byte{nil, {0xfa, 0x3f, 0x80, 0, 0}, {0xf7}, {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, make([]byte, MaxEVMPlanEncodedBytes+1)} {
		assertBadPlan(t, c, data)
	}
}

func TestEVMPlanEveryAcceptedFieldMutationChangesCommitment(t *testing.T) {
	c := newPlanCodec(t)
	for _, fixture := range planFixtures(t)[:3] {
		plan := planFixtureValue(t, fixture)
		original, _ := c.EncodePlan(plan)
		originalHash, _ := c.HashPlan(plan)
		mutations := []func(referenceMap){
			func(m referenceMap) { m[4].(referenceMap)[2] = "2" },
			func(m referenceMap) { m[4].(referenceMap)[5] = "instance-2" },
			func(m referenceMap) { m[4].(referenceMap)[6] = "wallet-B" },
			func(m referenceMap) { m[4].(referenceMap)[7] = "address-2" },
			func(m referenceMap) { m[4].(referenceMap)[8] = "key-B" },
			func(m referenceMap) { m[4].(referenceMap)[9] = "test/backend/v1" },
			func(m referenceMap) { m[4].(referenceMap)[11] = "m/1" },
			func(m referenceMap) { m[4].(referenceMap)[12].([]byte)[0] ^= 2 },
			func(m referenceMap) { m[7].(referenceMap)[2].([]byte)[0] ^= 1 },
			func(m referenceMap) { m[7].(referenceMap)[4] = uint64(23) },
			func(m referenceMap) { m[7].(referenceMap)[7] = uint64(100001) },
			func(m referenceMap) { m[7].(referenceMap)[8].([]byte)[31] ^= 1 },
			func(m referenceMap) { m[7].(referenceMap)[9].([]byte)[31] ^= 1 },
		}
		for _, mutate := range mutations {
			m := planWireTree(t, original)
			mutate(m)
			changed, err := c.DecodePlan(planReferenceBytes(t, m))
			if err != nil {
				t.Fatal("valid mutation rejected", err)
			}
			digest, err := c.HashPlan(changed)
			if err != nil || digest == originalHash {
				t.Fatal("field omitted from commitment")
			}
		}
		for _, section := range []uint64{7, 8} {
			for key, v := range planWireTree(t, original)[section].(referenceMap) {
				value, ok := v.([]byte)
				if !ok || len(value) == 0 {
					continue
				}
				m := planWireTree(t, original)
				m[section].(referenceMap)[key].([]byte)[len(value)-1] ^= 1
				changed, err := c.DecodePlan(planReferenceBytes(t, m))
				if err == nil {
					digest, e := c.HashPlan(changed)
					if e != nil || digest == originalHash {
						t.Fatal("body byte omitted from hash")
					}
				}
			}
		}
	}
}

func TestEVMPlanLargeDataKeepsIdentityLimitAndOwnsBuffers(t *testing.T) {
	c := newPlanCodec(t)
	plan := planFixtureValue(t, planFixtures(t)[2])
	h, p := plan.Header(), plan.Parameters()
	h.Binding.Selection.Chain.Reference = strings.Repeat("1", 77)
	h.Binding.Wallet.InstanceID = domaincore.InstanceID(strings.Repeat("i", 128))
	h.Binding.Wallet.WalletID = domaincore.WalletID(strings.Repeat("w", 128))
	h.Binding.AddressID = strings.Repeat("a", 128)
	h.Binding.KeyRef = strings.Repeat("k", 128)
	h.Binding.BackendID = strings.Repeat("b", 128)
	h.Binding.DerivationPath = "m" + strings.Repeat("/2147483647'", 255)
	data, _ := domainevm.NewCalldata(bytes.Repeat([]byte{0xab}, domainevm.MaxCalldataBytes))
	plan, err := domainevm.NewTrustedContractCallPlan(h, p, domainevm.TrustedContractCallPlanFields{ContractAddress: plan.To(), NativeValue: plan.Value(), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := c.EncodePlan(plan)
	if err != nil || len(encoded) <= maxEncodedBytes || len(encoded) > MaxEVMPlanEncodedBytes {
		t.Fatal("large plan bound", err)
	}
	if c.modes.validate(encoded) == nil {
		t.Fatal("frozen identity limit was relaxed")
	}
	decoded, err := c.DecodePlan(encoded)
	if err != nil {
		t.Fatal(err)
	}
	encoded[0] ^= 1
	owned, _ := decoded.Data().Bytes()
	owned[0] = 0
	if retained, _ := decoded.Data().Bytes(); retained[0] != 0xab {
		t.Fatal("decoded data borrowed input/getter")
	}
	a, _ := c.EncodePlan(plan)
	a[0] ^= 1
	b, _ := c.EncodePlan(plan)
	if bytes.Equal(a, b) {
		t.Fatal("encoder reused mutable output")
	}
}

func TestEVMPlanCodecNilZeroInvalidAndConcurrent(t *testing.T) {
	plan := planFixtureValue(t, planFixtures(t)[0])
	for _, c := range []*EVMPlanCodec{nil, {}} {
		if b, e := c.EncodePlan(plan); e != domaincore.ErrCanonicalCodecUnavailable || b != nil {
			t.Fatal("uninitialized encode")
		}
		if h, e := c.HashPlan(plan); e != domaincore.ErrCanonicalCodecUnavailable || h != (domainchain.PlanHash{}) {
			t.Fatal("uninitialized hash")
		}
		if p, e := c.DecodePlan(nil); e != domaincore.ErrCanonicalCodecUnavailable || !reflect.ValueOf(p).IsZero() {
			t.Fatal("uninitialized decode")
		}
	}
	c := newPlanCodec(t)
	if b, e := c.EncodePlan(domainevm.TransactionPlan{}); e != domaincore.ErrInvalidArgument || b != nil {
		t.Fatal("zero plan encoded")
	}
	if h, e := c.HashPlan(domainevm.TransactionPlan{}); e != domaincore.ErrInvalidArgument || h != (domainchain.PlanHash{}) {
		t.Fatal("partial hash")
	}
	want, _ := c.EncodePlan(plan)
	wantHash, _ := c.HashPlan(plan)
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			for range 20 {
				b, e := c.EncodePlan(plan)
				h, he := c.HashPlan(plan)
				p, de := c.DecodePlan(want)
				if e != nil || he != nil || de != nil || !bytes.Equal(b, want) || h != wantHash || p.ValidateStructure() != nil {
					t.Error("concurrent codec drift")
				}
			}
		})
	}
	wait.Wait()
}

func TestEVMPlanOperationModeAndUnknownAccountingAreCommitted(t *testing.T) {
	c := newPlanCodec(t)
	native := planFixtureValue(t, planFixtures(t)[0])
	data, _ := domainevm.NewCalldata(nil)
	trusted, err := domainevm.NewTrustedContractCallPlan(native.Header(), native.Parameters(), domainevm.TrustedContractCallPlanFields{ContractAddress: native.To(), NativeValue: native.Value(), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := c.HashPlan(native)
	b, _ := c.HashPlan(trusted)
	if a == b {
		t.Fatal("identical outer transaction lost operation/accounting semantics")
	}
	encoded, _ := c.EncodePlan(trusted)
	m := planWireTree(t, encoded)
	details := m[8].(referenceMap)
	if m[6] != "outer_transaction_only" || details[1] != "not_applicable" || details[2] != nil || details[3] != nil || details[4] != nil {
		t.Fatal("unknown internal token spending became zero")
	}
	details[4] = make([]byte, 32)
	assertBadPlan(t, c, planReferenceBytes(t, m))
}

// Insert a reviewed raw value into a canonical uint-key map. Test-only helper
// for noncanonical nested encodings; production never builds CBOR manually.
func planMapWithRaw(t testing.TB, m referenceMap, selected uint64, raw []byte) []byte {
	t.Helper()
	out := referenceHead(5, uint64(len(m)))
	for key := uint64(1); key <= uint64(len(m)); key++ {
		out = append(out, referenceHead(0, key)...)
		if key == selected {
			out = append(out, raw...)
			continue
		}
		value, err := referenceEncode(m[key])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, value...)
	}
	return out
}

func TestEVMPlanRejectsNestedAliasesUnsortedMapsAndDuplicateKeys(t *testing.T) {
	c := newPlanCodec(t)
	original, _ := c.EncodePlan(planFixtureValue(t, planFixtures(t)[0]))
	for _, section := range []uint64{0, 4, 7, 8} {
		root := planWireTree(t, original)
		m := root
		if section != 0 {
			m = root[section].(referenceMap)
		}
		// Correctly encoded values but reversed map-key order.
		unsorted := referenceHead(5, uint64(len(m)))
		for key := uint64(len(m)); key > 0; key-- {
			value, _ := referenceEncode(m[key])
			unsorted = append(unsorted, referenceHead(0, key)...)
			unsorted = append(unsorted, value...)
		}
		duplicate := referenceHead(5, uint64(len(m)+1))
		canonical := planReferenceBytes(t, m)
		duplicate = append(duplicate, canonical[1:]...)
		value, _ := referenceEncode(m[1])
		duplicate = append(duplicate, 0x01)
		duplicate = append(duplicate, value...)
		for _, invalid := range [][]byte{unsorted, duplicate} {
			if section == 0 {
				assertBadPlan(t, c, invalid)
			} else {
				assertBadPlan(t, c, planMapWithRaw(t, root, section, invalid))
			}
		}
	}
	root := planWireTree(t, original)
	tx := root[7].(referenceMap)
	aliases := [][]byte{
		{0x18, 0x00},       // nonminimal nonce zero
		{0xfa, 0, 0, 0, 0}, // float nonce zero
		{0xf4},             // bool nonce
		{0xc2, 0x41, 0},    // bignum tag
	}
	for _, raw := range aliases {
		assertBadPlan(t, c, planMapWithRaw(t, root, 7, planMapWithRaw(t, tx, 4, raw)))
	}
	// Fixed-width address encoded as an integer array cannot alias bstr20.
	array := make([]any, 20)
	for i := range array {
		array[i] = uint64(0x11)
	}
	tx[2] = array
	assertBadPlan(t, c, planReferenceBytes(t, root))
}

func FuzzEVMPlanFieldCommitment(f *testing.F) {
	f.Add(uint8(0), uint8(0), uint64(1))
	f.Add(uint8(1), uint8(3), uint64(42))
	f.Add(uint8(2), uint8(8), ^uint64(0))
	fixtures := planFixtures(f)
	c := newPlanCodec(f)
	f.Fuzz(func(t *testing.T, branch, field uint8, value uint64) {
		plan := planFixtureValue(t, fixtures[int(branch)%3])
		original, _ := c.EncodePlan(plan)
		before, _ := c.HashPlan(plan)
		m := planWireTree(t, original)
		tx := m[7].(referenceMap)
		details := m[8].(referenceMap)
		switch field % 9 {
		case 0:
			tx[4] = value
		case 1:
			tx[7] = value
		case 2:
			tx[2].([]byte)[int(value%20)] ^= 1
		case 3:
			tx[3].([]byte)[int(value%20)] ^= 1
		case 4:
			tx[5].([]byte)[int(value%32)] ^= 1
		case 5:
			tx[8].([]byte)[int(value%32)] ^= 1
		case 6:
			m[4].(referenceMap)[12].([]byte)[int(value%32)] ^= 2
		case 7:
			if data := tx[6].([]byte); len(data) > 0 {
				data[int(value%uint64(len(data)))] ^= 1
			} else {
				tx[6] = []byte{1}
			}
		case 8:
			if amount, ok := details[4].([]byte); ok {
				amount[int(value%32)] ^= 1
			} else {
				details[4] = make([]byte, 32)
			}
		}
		mutated := planReferenceBytes(t, m)
		changed, err := c.DecodePlan(mutated)
		if err != nil {
			if !reflect.ValueOf(changed).IsZero() {
				t.Fatal("partial mutation")
			}
			return
		}
		after, err := c.HashPlan(changed)
		if err != nil || !bytes.Equal(mutated, original) && before == after {
			t.Fatal("accepted field mutation was not committed")
		}
	})
}

func FuzzEVMPlanCanonical(f *testing.F) {
	for _, v := range planFixtures(f) {
		b, _ := hex.DecodeString(v.CBORHex)
		f.Add(b)
	}
	f.Add([]byte{0xa0})
	c := newPlanCodec(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		plan, err := c.DecodePlan(data)
		if err != nil {
			if !reflect.ValueOf(plan).IsZero() {
				t.Fatal("partial plan")
			}
			return
		}
		encoded, e := c.EncodePlan(plan)
		digest, he := c.HashPlan(plan)
		if e != nil || he != nil || !bytes.Equal(encoded, data) || len(encoded) > MaxEVMPlanEncodedBytes {
			t.Fatal("noncanonical plan accepted")
		}
		independent := planReferenceBytes(t, planWireTree(t, data))
		if !bytes.Equal(independent, encoded) {
			t.Fatal("independent CBOR mismatch")
		}
		if [32]byte(digest) != sha256.Sum256(append(append([]byte(EVMPlanDomain), 0), encoded...)) {
			t.Fatal("plan hash mismatch")
		}
	})
}
