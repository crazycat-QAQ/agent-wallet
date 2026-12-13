package localhd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Dependency evaluation only. Every seed, key and signature below is a public
// fixture, never wallet material. Production handles and gates are later items.
func TestBIP32DependencyPublishedAnswers(t *testing.T) {
	// BIP-32 test vector 1, sampled at m, m/0H and m/0H/1.
	cases := []struct {
		name string
		path []uint32
		xpub string
	}{
		{"m", nil, "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"},
		{"m/0H", []uint32{hdkeychain.HardenedKeyStart}, "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"},
		{"m/0H/1", []uint32{hdkeychain.HardenedKeyStart, 1}, "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := publicRoot(t)
			for _, index := range tc.path {
				child, err := key.Derive(index)
				if err != nil {
					t.Fatal("standard derivation failed")
				}
				t.Cleanup(child.Zero)
				key = child
			}
			public, err := key.Neuter()
			if err != nil {
				t.Fatal("public derivation failed")
			}
			t.Cleanup(public.Zero)
			if public.String() != tc.xpub {
				t.Fatal("derived public answer differs from BIP-32")
			}
		})
	}
}

func TestBIP32DependencyPublicDerivationAndErrors(t *testing.T) {
	root := publicRoot(t)
	public, err := root.Neuter()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(public.Zero)
	privateChild, err := root.Derive(7)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(privateChild.Zero)
	privateChildPublic, err := privateChild.Neuter()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(privateChildPublic.Zero)
	publicChild, err := public.Derive(7)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(publicChild.Zero)
	if publicChild.String() != privateChildPublic.String() {
		t.Fatal("public and private non-hardened derivations differ")
	}
	if child, err := public.Derive(hdkeychain.HardenedKeyStart); !errors.Is(err, hdkeychain.ErrDeriveHardFromPublic) || child != nil {
		t.Fatal("public hardened derivation was accepted")
	}
	if key, err := public.ECPrivKey(); !errors.Is(err, hdkeychain.ErrNotPrivExtKey) || key != nil {
		t.Fatal("public extended key released a private key")
	}
	for _, length := range []int{0, 15, 65} {
		if key, err := hdkeychain.NewMaster(make([]byte, length), &chaincfg.MainNetParams); !errors.Is(err, hdkeychain.ErrInvalidSeedLen) || key != nil {
			t.Fatal("invalid seed length was accepted")
		}
	}
}

func TestBIP32DependencyNeuterSharesBuffers(t *testing.T) {
	root := publicRoot(t)
	public, err := root.Neuter()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(public.Zero)
	chainCodeSnapshot := public.ChainCode()
	root.Zero()
	// Neuter shares chain-code buffers. A descriptor must copy before the
	// private handle is destroyed; Zero does not promise independent ownership.
	if !bytes.Equal(public.ChainCode(), make([]byte, 32)) || bytes.Equal(chainCodeSnapshot, make([]byte, 32)) {
		t.Fatal("pinned upstream ownership behavior changed; review adapter cleanup")
	}
}

func TestGethCryptoDependencyPublishedSignature(t *testing.T) {
	// Geth v1.17.7 crypto/signature_test.go public recovery/verification vector.
	digest := decodePublicHex(t, "ce0677bb30baa8cf067c88db9811f4333d131bf8bcf12fe7065d211dce971008")
	sig := decodePublicHex(t, "90f27b8b488db00b00606796d2987f6a5f59ae62ea05effe84fef5b8b0e549984a691139ad57a3f0b906637673aa2f63d1f55cb1a69199d4009eea23ceaddc9301")
	public := decodePublicHex(t, "04e32df42865e97135acfb65f3bae71bdc86f4d49150ad6a440b6f15878109880a0a2b2667f7e725ceea70c673093bf67663e0312623c8e091b13cf2c0f11ef652")
	if !ethcrypto.VerifySignature(public, digest, sig[:64]) {
		t.Fatal("public signature answer did not verify")
	}
	recovered, err := ethcrypto.Ecrecover(digest, sig)
	if err != nil || !bytes.Equal(recovered, public) {
		t.Fatal("public recovery answer differs")
	}
	key, err := ethcrypto.UnmarshalPubkey(public)
	if err != nil || !ecdsa.Verify(key, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:64])) {
		t.Fatal("public signature did not verify with Go ECDSA")
	}
}

func TestBIP32PrivateKeyWorksWithGethCrypto(t *testing.T) {
	root := publicRoot(t)
	child, err := root.Derive(hdkeychain.HardenedKeyStart)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(child.Zero)
	private, err := child.ECPrivKey()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	raw := private.Serialize()
	defer clear(raw)
	key, err := ethcrypto.ToECDSA(raw)
	if err != nil {
		t.Fatal("BIP-32 private key is incompatible with Geth")
	}
	defer key.D.SetInt64(0) // Public fixture only; not a complete erasure guarantee.
	digest := sha256.Sum256([]byte("walletd/chapter05/dependency-probe/v1"))
	sig, err := ethcrypto.Sign(digest[:], key)
	if err != nil || len(sig) != 65 || sig[64] > 1 {
		t.Fatal("Geth signature shape differs")
	}
	second, err := ethcrypto.Sign(digest[:], key)
	if err != nil || !bytes.Equal(sig, second) {
		t.Fatal("Geth signing is not deterministic for the public fixture")
	}
	public := private.PubKey().SerializeCompressed()
	if !ethcrypto.VerifySignature(public, digest[:], sig[:64]) {
		t.Fatal("BIP-32/Geth signature did not verify")
	}
	recovered, err := ethcrypto.SigToPub(digest[:], sig)
	if err != nil || !bytes.Equal(ethcrypto.CompressPubkey(recovered), public) {
		t.Fatal("BIP-32/Geth public key recovery differs")
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:64])
	if !ethcrypto.ValidateSignatureValues(sig[64], r, s, true) {
		t.Fatal("signature is not canonical low-S")
	}
	high := bytes.Clone(sig[:64])
	new(big.Int).Sub(ethcrypto.S256().Params().N, s).FillBytes(high[32:])
	if ethcrypto.VerifySignature(public, digest[:], high) {
		t.Fatal("malleable high-S signature was accepted")
	}
	for _, length := range []int{0, 31, 33} {
		if result, err := ethcrypto.Sign(make([]byte, length), key); err == nil || result != nil {
			t.Fatal("invalid digest size released a signature")
		}
	}
}

func publicRoot(t testing.TB) *hdkeychain.ExtendedKey {
	t.Helper()
	key, err := hdkeychain.NewMaster(decodePublicHex(t, "000102030405060708090a0b0c0d0e0f"), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Zero)
	return key
}

func decodePublicHex(t testing.TB, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal("invalid public dependency fixture")
	}
	return decoded
}
