package localhd

import (
	"fmt"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	chaincfg "github.com/btcsuite/btcd/chaincfg/v2"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/hdvectors"
	"strings"
	"testing"
)

func TestOfficialBIP32DerivationVectors(t *testing.T) {
	for _, vector := range hdvectors.BIP32(t).Vectors {
		for _, node := range vector.Nodes {
			t.Run(vector.ID+"/"+node.Path, func(t *testing.T) {
				path, err := walletmodel.ParseDerivationPath(node.Path)
				if err != nil {
					t.Fatal("official canonical path rejected")
				}
				indices, err := path.Indices()
				if err != nil {
					t.Fatal(err)
				}
				key, err := hdkeychain.NewMaster(decodePublicHex(t, vector.SeedHex), &chaincfg.MainNetParams)
				if err != nil {
					t.Fatal("official master derivation failed")
				}
				t.Cleanup(key.Zero)
				for _, index := range indices {
					child, err := key.Derive(index)
					if err != nil {
						t.Fatal("official child derivation failed")
					}
					t.Cleanup(child.Zero)
					key = child
				}
				if key.String() != node.XPrv || int(key.Depth()) != len(indices) {
					t.Fatal("private derivation differs from the official answer")
				}
				public, err := key.Neuter()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(public.Zero)
				if public.String() != node.XPub {
					t.Fatal("public derivation differs from the official answer")
				}
				for _, encoded := range []string{node.XPrv, node.XPub} {
					parsed, err := hdkeychain.NewKeyFromString(encoded)
					if err != nil {
						t.Fatal("official extended key failed to parse")
					}
					t.Cleanup(parsed.Zero)
					if parsed.String() != encoded {
						t.Fatal("extended key serialization differs")
					}
				}
			})
		}
	}
}

func TestOfficialBIP32PublicDerivationVectors(t *testing.T) {
	for _, vector := range hdvectors.BIP32(t).Vectors {
		parents := map[string]string{}
		for _, node := range vector.Nodes {
			parents[node.Path] = node.XPub
			path, err := walletmodel.ParseDerivationPath(node.Path)
			if err != nil {
				t.Fatal(err)
			}
			indices, err := path.Indices()
			if err != nil {
				t.Fatal(err)
			}
			if len(indices) == 0 || indices[len(indices)-1]&walletmodel.HardenedDerivationBit != 0 {
				continue
			}
			t.Run(vector.ID+"/"+node.Path, func(t *testing.T) {
				parent := node.Path[:strings.LastIndex(node.Path, "/")]
				key, err := hdkeychain.NewKeyFromString(parents[parent])
				if err != nil {
					t.Fatal("official parent public key missing or invalid")
				}
				t.Cleanup(key.Zero)
				child, err := key.Derive(indices[len(indices)-1])
				if err != nil {
					t.Fatal("official public derivation failed")
				}
				t.Cleanup(child.Zero)
				if child.String() != node.XPub {
					t.Fatal("public-only derivation differs from the official answer")
				}
			})
		}
	}
}

// Seed -> root xprv is language-independent: check all 240 reference seeds.
// This does not enable multilingual mnemonic input in the English-only codec.
func TestOfficialBIP39RootKeyVectors(t *testing.T) {
	for language, vectors := range hdvectors.BIP39(t) {
		for i, vector := range vectors {
			t.Run(fmt.Sprintf("%s-%02d", language, i), func(t *testing.T) {
				key, err := hdkeychain.NewMaster(decodePublicHex(t, vector.SeedHex), &chaincfg.MainNetParams)
				if err != nil {
					t.Fatal("reference Seed failed master derivation")
				}
				defer key.Zero()
				if key.String() != vector.RootXPrv {
					t.Fatal("BIP-39 Seed root differs from the reference xprv")
				}
			})
		}
	}
}

func TestOfficialBIP32InvalidExtendedKeyCharacterization(t *testing.T) {
	// These eight inputs remain INVALID according to BIP-32. Expected parser
	// acceptance records a pinned dependency limitation, never validation policy.
	// Production has no xprv/xpub import; a future import must add semantic checks
	// for version/key kind and depth-zero metadata, not trust NewKeyFromString.
	acceptedByUpstream := map[string]bool{
		"bip32-5-01": true, "bip32-5-02": true,
		"bip32-5-07": true, "bip32-5-08": true,
		"bip32-5-09": true, "bip32-5-10": true,
		"bip32-5-11": true, "bip32-5-12": true,
	}
	for _, vector := range hdvectors.BIP32(t).InvalidExtendedKeys {
		t.Run(vector.ID, func(t *testing.T) {
			key, err := hdkeychain.NewKeyFromString(vector.Encoded)
			if key != nil {
				defer key.Zero()
			}
			if acceptedByUpstream[vector.ID] {
				if err != nil || key == nil {
					t.Fatal("upstream parser behavior changed: review invalid-encoding limitation")
				}
			} else if err == nil || key != nil {
				t.Fatal("upstream accepted an additional officially invalid encoding")
			}
		})
	}
}
