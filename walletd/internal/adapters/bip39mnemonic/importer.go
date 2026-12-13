package bip39mnemonic

import (
	"context"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

// Importer builds canonical, caller-owned import material. It performs no wallet
// registration, storage, identity authorization or generic plaintext export.
type Importer struct{}

var _ walletports.MnemonicMaterialImporter = Importer{}

func (Importer) Import(ctx context.Context, words secretmodel.SecretBytes, passphrase *secretmodel.SecretBytes) (walletmodel.ImportedMnemonicMaterial, error) {
	return productionCodecEngine().importMaterial(ctx, words, passphrase)
}

func (e codecEngine) importMaterial(ctx context.Context, words secretmodel.SecretBytes, passphrase *secretmodel.SecretBytes) (result walletmodel.ImportedMnemonicMaterial, err error) {
	completed := false
	defer func() {
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		err = codecError(err)
		if !completed || err != nil {
			result.Destroy()
			result = walletmodel.ImportedMnemonicMaterial{}
		}
	}()
	err = e.withInputs(ctx, words, passphrase, func(canonical, pass []byte) error {
		entropy, err := e.decodeCanonical(ctx, canonical)
		defer clear(entropy)
		if err != nil {
			return err
		}
		seed, err := e.checkedSeed(ctx, canonical, pass)
		defer clear(seed)
		if err != nil {
			return err
		}
		result.Entropy, err = secretmodel.NewSecretBytes(entropy)
		if err != nil {
			return err
		}
		result.Mnemonic, err = secretmodel.NewSecretBytes(canonical)
		if err != nil {
			return err
		}
		result.Seed, err = secretmodel.NewSecretBytes(seed)
		if err != nil {
			return err
		}
		if passphrase != nil {
			owned, err := secretmodel.NewSecretBytes(pass)
			if err != nil {
				return err
			}
			result.Passphrase = &owned
		}
		result.Encoding = (BIP39MnemonicCodec{}).Format()
		return nil
	})
	completed = true
	return result, err
}
