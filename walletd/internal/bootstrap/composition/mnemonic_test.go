package composition

import (
	"bytes"
	"context"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

func TestFixedMnemonicGenerationFactory(t *testing.T) {
	var factory func() bip39mnemonic.Generator = newMnemonicGenerator
	var generator walletports.MnemonicGenerator = factory()
	material, err := generator.Generate(context.Background())
	if err != nil {
		t.Fatal("fixed mnemonic generation factory failed")
	}
	defer material.Destroy()
	if material.Encoding.Validate() != nil || material.Entropy.Len() != 32 || material.Seed.Len() != 64 || material.Mnemonic.Len() == 0 {
		t.Fatal("fixed generation profile changed")
	}
}

func TestFixedMnemonicCodecAndImportFactories(t *testing.T) {
	var codecFactory func() bip39mnemonic.BIP39MnemonicCodec = newMnemonicCodec
	var importFactory func() bip39mnemonic.Importer = newMnemonicMaterialImporter
	var codec walletports.MnemonicCodec = codecFactory()
	var importer walletports.MnemonicMaterialImporter = importFactory()
	generated, err := newMnemonicGenerator().Generate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer generated.Destroy()
	if codec.Format() != generated.Encoding {
		t.Fatal("codec/generator formats differ")
	}
	imported, err := importer.Import(context.Background(), generated.Mnemonic, nil)
	if err != nil {
		t.Fatal("fixed importer rejected generated words")
	}
	defer imported.Destroy()
	if err := generated.Seed.Use(func(first []byte) error {
		return imported.Seed.Use(func(second []byte) error {
			if !bytes.Equal(first, second) {
				t.Fatal("fixed codec and generator disagree")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}
