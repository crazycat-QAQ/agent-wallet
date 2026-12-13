package evm_test

import (
	"bytes"
	"context"
	"crypto/elliptic"
	standardsha3 "crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	legacysha3 "golang.org/x/crypto/sha3"

	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type publicAddressFixture struct {
	Name             string `json:"name"`
	CompressedHex    string `json:"compressedHex"`
	UncompressedHex  string `json:"uncompressedHex"`
	Address          string `json:"address"`
	SeedHex          string `json:"seedHex"`
	Path             string `json:"path"`
	RootPublicKeyHex string `json:"rootPublicKeyHex"`
	RootChainCodeHex string `json:"rootChainCodeHex"`
}

func publicAddressFixtures(t testing.TB) []publicAddressFixture {
	t.Helper()
	var suite struct {
		Vectors []publicAddressFixture `json:"vectors"`
	}
	data, err := os.ReadFile("testdata/public-key-address-v1/vectors.json")
	if err != nil || json.Unmarshal(data, &suite) != nil || len(suite.Vectors) != 8 {
		t.Fatal("address fixtures unavailable", err)
	}
	return suite.Vectors
}
func publicFixtureBytes(t testing.TB, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPublicKeyAddressMatchesIndependentAndPublishedVectors(t *testing.T) {
	codec := evmadapter.PublicKeyAddressCodec{}
	for _, vector := range publicAddressFixtures(t) {
		t.Run(vector.Name, func(t *testing.T) {
			var previous domainevm.Address
			for _, encoded := range []string{vector.CompressedHex, vector.UncompressedHex} {
				input := publicFixtureBytes(t, encoded)
				before := bytes.Clone(input)
				got, err := codec.FromPublicKey(context.Background(), input)
				text, getErr := got.Hex()
				if err != nil || getErr != nil || text != vector.Address || !bytes.Equal(input, before) {
					t.Fatal("public-key/address answer mismatch", err)
				}
				if previous.Validate() == nil && got != previous {
					t.Fatal("compressed/uncompressed points changed address")
				}
				previous = got
				input[0] ^= 0xff
				if retained, _ := got.Hex(); retained != vector.Address {
					t.Fatal("address borrowed public input")
				}
			}
		})
	}
}

func TestPublicKeyAddressRejectsInvalidLengthsPrefixesAndCurvePoints(t *testing.T) {
	codec := evmadapter.PublicKeyAddressCodec{}
	compressed := publicFixtureBytes(t, publicAddressFixtures(t)[3].CompressedHex)
	uncompressed := publicFixtureBytes(t, publicAddressFixtures(t)[3].UncompressedHex)
	for _, size := range []int{0, 1, 20, 32, 34, 64, 66, 128, 1 << 20} {
		bad := bytes.Repeat([]byte{2}, size)
		if got, err := codec.FromPublicKey(context.Background(), bad); err != domaincore.ErrInvalidArgument || got != (domainevm.Address{}) {
			t.Fatal("invalid width accepted", size)
		}
	}
	for _, source := range [][]byte{compressed, uncompressed} {
		for _, prefix := range []byte{0, 1, 5, 6, 7, 0xff} {
			bad := bytes.Clone(source)
			bad[0] = prefix
			if got, err := codec.FromPublicKey(context.Background(), bad); err != domaincore.ErrInvalidArgument || got != (domainevm.Address{}) {
				t.Fatal("noncanonical SEC1 prefix accepted")
			}
		}
	}
	p, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
	xAtPrime := make([]byte, 33)
	xAtPrime[0] = 2
	p.FillBytes(xAtPrime[1:])
	zeroXY := make([]byte, 65)
	zeroXY[0] = 4
	badY := bytes.Clone(uncompressed)
	badY[64] ^= 1
	noSquareRoot := make([]byte, 33)
	noSquareRoot[0] = 2 // x=0, y²=7 has no root in this field.
	px, py := elliptic.P256().ScalarBaseMult([]byte{1})
	p256 := elliptic.Marshal(elliptic.P256(), px, py)
	for _, bad := range [][]byte{xAtPrime, zeroXY, badY, noSquareRoot, p256, []byte(publicAddressFixtures(t)[0].CompressedHex)} {
		if got, err := codec.FromPublicKey(context.Background(), bad); err != domaincore.ErrInvalidArgument || got != (domainevm.Address{}) {
			t.Fatal("invalid point/encoding accepted")
		}
	}
}

func TestPublicKeyAddressUsesUnprefixedXYAndLegacyKeccak(t *testing.T) {
	v := publicAddressFixtures(t)[0]
	raw := publicFixtureBytes(t, v.UncompressedHex)
	standard := standardsha3.Sum256(raw[1:])
	withPrefix := legacysha3.NewLegacyKeccak256()
	_, _ = withPrefix.Write(raw)
	if "0x"+hex.EncodeToString(standard[12:]) == v.Address || "0x"+hex.EncodeToString(withPrefix.Sum(nil)[12:]) == v.Address {
		t.Fatal("fixture failed to distinguish hash/preimage mistakes")
	}
	codec := evmadapter.PublicKeyAddressCodec{}
	g, _ := codec.FromPublicKey(context.Background(), publicFixtureBytes(t, publicAddressFixtures(t)[3].CompressedHex))
	negative, _ := codec.FromPublicKey(context.Background(), publicFixtureBytes(t, publicAddressFixtures(t)[4].CompressedHex))
	if g == negative {
		t.Fatal("public-key y parity was discarded")
	}
}

type cancelledBeforePublish struct {
	context.Context
	cancel context.CancelFunc
	checks atomic.Uint32
}

func (c *cancelledBeforePublish) Err() error {
	if c.checks.Add(1) > 1 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestPublicKeyAddressContextNeverReleasesPartialResult(t *testing.T) {
	codec := evmadapter.PublicKeyAddressCodec{}
	input := publicFixtureBytes(t, publicAddressFixtures(t)[0].CompressedHex)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	publishContext, cancelPublish := context.WithCancel(context.Background())
	defer cancelPublish()
	for _, item := range []struct {
		ctx  context.Context
		want error
	}{{nil, domaincore.ErrInvalidArgument}, {cancelled, context.Canceled}, {&cancelledBeforePublish{Context: publishContext, cancel: cancelPublish}, context.Canceled}} {
		if got, err := codec.FromPublicKey(item.ctx, input); err != item.want || got != (domainevm.Address{}) {
			t.Fatal("canceled context released address", err)
		}
	}
}

type publicHDGuard struct{ ctx context.Context }

func (g publicHDGuard) Context() context.Context { return g.ctx }
func (g publicHDGuard) Check(ctx context.Context) error {
	if err := g.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

func TestPublicKeyAddressMatchesLocalHDDerivedPublicAndIndependentSeedPaths(t *testing.T) {
	ctx := context.Background()
	codec := evmadapter.PublicKeyAddressCodec{}
	for _, vector := range publicAddressFixtures(t) {
		if vector.SeedHex == "" {
			continue
		}
		t.Run(vector.Path, func(t *testing.T) {
			seed, err := secretmodel.NewSecretBytes(publicFixtureBytes(t, vector.SeedHex))
			if err != nil {
				t.Fatal(err)
			}
			defer seed.Destroy()
			expected, err := (localhd.RootDeriver{}).RootIdentity(ctx, seed)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(expected.PublicKey[:]) != vector.RootPublicKeyHex || hex.EncodeToString(expected.ChainCode[:]) != vector.RootChainCodeHex {
				t.Fatal("independent root identity mismatch")
			}
			binding := walletmodel.RootKeyBinding{Ref: domaincore.WalletRef{InstanceID: "address-test", WalletID: "public-hd"}, KeyRef: "root"}
			deriver := localhd.BIP32Deriver{}
			root, err := deriver.OpenRoot(ctx, binding, expected, seed, publicHDGuard{ctx: ctx})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { root.Destroy(); <-root.Cleared() }()
			path, err := walletmodel.ParseDerivationPath(vector.Path)
			if err != nil {
				t.Fatal(err)
			}
			derived, err := deriver.DerivePublic(ctx, root, path)
			if err != nil || derived.Root != binding || derived.Path != path || hex.EncodeToString(derived.PublicKey[:]) != vector.CompressedHex {
				t.Fatal("independent BIP32 public point mismatch", err)
			}
			address, err := codec.FromPublicKey(ctx, derived.PublicKey[:])
			text, _ := address.Hex()
			if err != nil || text != vector.Address {
				t.Fatal("HD point/address bridge mismatch", err)
			}
		})
	}
}

func TestPublicKeyAddressConcurrentReadOnlyUse(t *testing.T) {
	v := publicAddressFixtures(t)[0]
	public := publicFixtureBytes(t, v.CompressedHex)
	codec := evmadapter.PublicKeyAddressCodec{}
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			for range 100 {
				got, err := codec.FromPublicKey(context.Background(), public)
				text, _ := got.Hex()
				if err != nil || text != v.Address {
					t.Error("concurrent conversion drift")
				}
			}
		})
	}
	wait.Wait()
}

// Independent, variable-time public-point oracle for fuzz tests only.
func publicAddressOracle(encoded []byte) ([]byte, bool) {
	compressed := len(encoded) == 33
	if !(compressed && (encoded[0] == 2 || encoded[0] == 3) || len(encoded) == 65 && encoded[0] == 4) {
		return nil, false
	}
	p, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
	x := new(big.Int).SetBytes(encoded[1:33])
	if x.Cmp(p) >= 0 {
		return nil, false
	}
	square := new(big.Int).Exp(x, big.NewInt(3), p)
	square.Add(square, big.NewInt(7))
	square.Mod(square, p)
	var y *big.Int
	if compressed {
		y = new(big.Int).Exp(square, new(big.Int).Rsh(new(big.Int).Add(p, big.NewInt(1)), 2), p)
		if y.Bit(0) != uint(encoded[0]&1) {
			y.Sub(p, y)
		}
	} else {
		y = new(big.Int).SetBytes(encoded[33:])
	}
	if y.Cmp(p) >= 0 || new(big.Int).Exp(y, big.NewInt(2), p).Cmp(square) != 0 {
		return nil, false
	}
	raw := make([]byte, 64)
	x.FillBytes(raw[:32])
	y.FillBytes(raw[32:])
	return raw, true
}

func FuzzEVMPublicKeyAddress(f *testing.F) {
	for _, vector := range publicAddressFixtures(f) {
		f.Add(publicFixtureBytes(f, vector.CompressedHex))
		f.Add(publicFixtureBytes(f, vector.UncompressedHex))
	}
	f.Add([]byte{2})
	f.Add(make([]byte, 65))
	codec := evmadapter.PublicKeyAddressCodec{}
	f.Fuzz(func(t *testing.T, encoded []byte) {
		raw, valid := publicAddressOracle(encoded)
		address, err := codec.FromPublicKey(context.Background(), encoded)
		if !valid {
			if err != domaincore.ErrInvalidArgument || address != (domainevm.Address{}) {
				t.Fatal("invalid public input accepted")
			}
			return
		}
		if err != nil {
			t.Fatal("valid canonical point rejected", err)
		}
		h := legacysha3.NewLegacyKeccak256()
		_, _ = h.Write(raw)
		sum := h.Sum(nil)
		text, e := address.Hex()
		if e != nil || text != "0x"+hex.EncodeToString(sum[12:]) || text != strings.ToLower(text) {
			t.Fatal("public address oracle mismatch")
		}
	})
}

func TestAllocationAddressCodecRejectsWrongCapabilityAndMatchesPureCodec(t *testing.T) {
	ctx := context.Background()
	pub, e := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	if e != nil {
		t.Fatal(e)
	}
	codec := evmadapter.AllocationAddressCodec{}
	text, e := codec.EncodeAddress(ctx, "secp256k1", "sec1/compressed", pub)
	if e != nil || text != "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf" {
		t.Fatal("allocation codec mismatch", e)
	}
	for _, input := range [][2]string{{"ed25519", "sec1/compressed"}, {"secp256k1", "sec1/uncompressed"}} {
		v, e := codec.EncodeAddress(ctx, input[0], input[1], pub)
		if e == nil || v != "" {
			t.Fatal("wrong algorithm accepted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if v, e := codec.EncodeAddress(canceled, "secp256k1", "sec1/compressed", pub); e == nil || v != "" {
		t.Fatal("canceled output escaped")
	}
}
