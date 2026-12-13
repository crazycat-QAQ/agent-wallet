package wallet

import walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"

// The application owns these returned materials. Revocation alone is not a
// drain: keep the enclosing runtime session until every active Use has exited.
// Never call this from one of the material's own Use callbacks.
func drainMnemonicMaterial(m walletmodel.ImportedMnemonicMaterial) {
	m.Destroy()
	<-m.Seed.Cleared()
	<-m.Entropy.Cleared()
	<-m.Mnemonic.Cleared()
	if m.Passphrase != nil {
		<-m.Passphrase.Cleared()
	}
}
