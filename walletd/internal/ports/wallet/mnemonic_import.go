package wallet

import (
	"context"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// MnemonicMaterialImporter accepts only bounded 12/24 English words and an
// optional BIP-39 passphrase, never a bare Seed/xprv. This is a trusted internal
// material operation, not the later KeyBackend MnemonicImporter that creates a
// persisted Candidate. Inputs remain caller-owned; results are independent and
// must be Destroyed. Only nil passphrase means empty. Ordinary failure returns
// zero material and stable input-free errors, without destroying caller inputs.
type MnemonicMaterialImporter interface {
	Import(context.Context, secretmodel.SecretBytes, *secretmodel.SecretBytes) (walletmodel.ImportedMnemonicMaterial, error)
}
