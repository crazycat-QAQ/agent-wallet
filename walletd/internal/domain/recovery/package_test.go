package recovery

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"testing"
)

func TestEnvelopeRejectsPlaintextAndMixedIdentity(t *testing.T) {
	id := Identity{Kind: LocalHD, HD: wallet.LocalHDBackupIdentity{Binding: wallet.RootKeyBinding{Ref: core.WalletRef{InstanceID: "A", WalletID: "W1"}, KeyRef: "K1"}, Environment: "test", BackendID: wallet.LocalHDBackendID, Root: wallet.LocalHDRootIdentity{Curve: wallet.LocalHDCurve, PublicKey: [33]byte{2, 1}, ChainCode: [32]byte{1}}, Encoding: wallet.MnemonicFormat{Wordlist: wallet.BIP39EnglishWordlist, Version: 1}}}
	raw := append([]byte("walletd/local-hd/recovery\x00\x00\x00\x00\x01"), bytes.Repeat([]byte{7}, 180)...)
	p := Envelope{Version: 1, Identity: id, Ciphertext: raw}
	if e := p.Validate(); e != nil {
		t.Fatal(e)
	}
	copy := p.Clone()
	copy.Ciphertext[90] ^= 1
	if p.ID() == copy.ID() {
		t.Fatal("alias or hash collision")
	}
	for _, change := range []func(*Envelope){func(p *Envelope) { p.Version = 2 }, func(p *Envelope) { p.Identity.MPC.KeyRef = "K1" }, func(p *Envelope) { p.Ciphertext = bytes.Repeat([]byte{1}, 256) }, func(p *Envelope) { p.Identity.HD.Binding.Ref.WalletID = "" }} {
		v := p.Clone()
		change(&v)
		if v.Validate() == nil {
			t.Fatal("accepted unsupported or unbound package")
		}
	}
}
