package wallet_test

import (
	"bytes"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"testing"
)

func TestLocalHDMnemonicSecretRoundTripAndMalformed(t *testing.T) {
	format := walletmodel.MnemonicFormat{Wordlist: walletmodel.BIP39EnglishWordlist, Version: 1}
	for _, n := range []int{16, 32} {
		raw := make([]byte, n)
		raw[n-1] = 1
		entropy, e := secretmodel.NewSecretBytes(raw)
		if e != nil {
			t.Fatal(e)
		}
		encoded, e := walletmodel.EncodeLocalHDMnemonicSecret(format, entropy)
		if e != nil {
			t.Fatal(e)
		}
		f, out, e := walletmodel.DecodeLocalHDMnemonicSecret(encoded)
		if e != nil || f != format {
			t.Fatal("encoding metadata lost")
		}
		if e = out.Use(func(b []byte) error {
			if !bytes.Equal(raw, b) {
				t.Fatal("entropy or leading zeros lost")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		entropy.Destroy()
		encoded.Destroy()
		if out.Len() != n {
			t.Fatal("decoded entropy aliases input")
		}
		out.Destroy()
	}
	for _, raw := range [][]byte{{1}, make([]byte, 32), bytes.Repeat([]byte{'a'}, 120)} {
		s, e := secretmodel.NewSecretBytes(raw)
		if e != nil {
			t.Fatal(e)
		}
		f, out, e := walletmodel.DecodeLocalHDMnemonicSecret(s)
		s.Destroy()
		if !errors.Is(e, domaincore.ErrInvalidMnemonic) || out.Len() != 0 || f != (walletmodel.MnemonicFormat{}) {
			t.Fatal("bad secret codec accepted")
		}
	}
}

func TestLocalHDFullRootIdentityHash(t *testing.T) {
	r := walletmodel.LocalHDRootIdentity{Curve: walletmodel.LocalHDCurve, PublicKey: [33]byte{2, 1}, ChainCode: [32]byte{3}}
	h, e := r.Hash()
	if e != nil || h == [32]byte{} {
		t.Fatal("valid full identity rejected")
	}
	other := r
	other.ChainCode[31]++
	chain, e := other.Hash()
	if e != nil || chain == h {
		t.Fatal("identity ignores full chain code")
	}
	other = r
	other.PublicKey[32]++
	public, e := other.Hash()
	if e != nil || public == h {
		t.Fatal("identity ignores full public key")
	}
	other = r
	other.Curve = "ed25519"
	if _, e = other.Hash(); !errors.Is(e, domaincore.ErrInvalidArgument) {
		t.Fatal("another curve silently accepted")
	}
}
