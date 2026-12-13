package composition

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"

// Fixed suite and internal system entropy; no caller nonce/reader/algorithm.
// KeyServices, unlock and init/run are still implemented in later steps.
func newEnvelopeCipher() envelopecipher.XChaCha20Poly1305 { return envelopecipher.XChaCha20Poly1305{} }
