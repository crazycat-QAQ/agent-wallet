package chain

import (
	"context"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
)

// AddressCodec owns chain-specific public-point/address conversion and canonical
// text. It is selected by trusted composition, separately from ProfileResolver;
// Catalog still returns Profile only. SDK/native address types stay in adapters.
// V1 composition supplies only EVM; new chains need their own codec and storage
// acceptance, not a default fallback. No secret or signing operation is exposed.
type AddressCodec interface {
	Descriptor() model.Descriptor
	EncodeAddress(ctx context.Context, curve, publicKeyEncoding string, publicKey []byte) (string, error)
}
