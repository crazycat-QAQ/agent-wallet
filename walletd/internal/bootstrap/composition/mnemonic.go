package composition

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"

// Fixed internal factory for later wallet creation. No import/display route,
// caller-selected randomness or runtime configuration is installed here.
func newMnemonicGenerator() bip39mnemonic.Generator { return bip39mnemonic.Generator{} }

func newMnemonicCodec() bip39mnemonic.BIP39MnemonicCodec  { return bip39mnemonic.BIP39MnemonicCodec{} }
func newMnemonicMaterialImporter() bip39mnemonic.Importer { return bip39mnemonic.Importer{} }
