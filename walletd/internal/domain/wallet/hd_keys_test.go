package wallet_test

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"testing"
)

func TestHDKeyBindingsRequireExplicitWalletAndChildPath(t *testing.T) {
	root := walletmodel.RootKeyBinding{Ref: domaincore.WalletRef{InstanceID: "instance", WalletID: "wallet"}, KeyRef: "root-key"}
	if root.Validate() != nil {
		t.Fatal("valid root identity rejected")
	}
	for _, invalid := range []walletmodel.RootKeyBinding{
		{}, {Ref: root.Ref}, {Ref: root.Ref, KeyRef: "../key"}, {Ref: domaincore.WalletRef{WalletID: "wallet"}, KeyRef: root.KeyRef},
	} {
		if invalid.Validate() == nil {
			t.Fatal("unscoped root identity accepted")
		}
	}
	path, _ := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/0")
	if (walletmodel.ChildKeyBinding{Root: root, Path: path}).Validate() != nil {
		t.Fatal("valid child binding rejected")
	}
	rootPath, _ := walletmodel.ParseDerivationPath("m")
	for _, invalid := range []walletmodel.ChildKeyBinding{{}, {Root: root}, {Root: root, Path: rootPath}, {Path: path}} {
		if invalid.Validate() == nil {
			t.Fatal("missing root or non-child path accepted")
		}
	}
}

func TestMnemonicFormatHasOneFixedEnglishEncoding(t *testing.T) {
	format := walletmodel.MnemonicFormat{Wordlist: walletmodel.BIP39EnglishWordlist, Version: walletmodel.BIP39EncodingV1}
	if format.Validate() != nil {
		t.Fatal("English BIP-39 format rejected")
	}
	for _, invalid := range []walletmodel.MnemonicFormat{{}, {Wordlist: "japanese", Version: 1}, {Wordlist: "English", Version: 1}, {Wordlist: "english", Version: 2}} {
		if invalid.Validate() == nil {
			t.Fatal("unapproved encoding accepted")
		}
	}
}
