package evm

import (
	"context"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/chain"
)

// AllocationAddressCodec adapts the pure EVM value conversion to the common
// allocation port. The current Local HD backend supplies compressed SEC1 only.
type AllocationAddressCodec struct{}

var _ ports.AddressCodec = AllocationAddressCodec{}

func (AllocationAddressCodec) Descriptor() chain.Descriptor { return model.Descriptor() }
func (AllocationAddressCodec) EncodeAddress(ctx context.Context, curve, encoding string, pub []byte) (string, error) {
	if ctx == nil {
		return "", core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return "", e
	}
	if curve != "secp256k1" || encoding != "sec1/compressed" || len(pub) != 33 {
		return "", core.ErrInvalidArgument
	}
	a, e := (PublicKeyAddressCodec{}).FromPublicKey(ctx, pub)
	if e != nil {
		return "", e
	}
	return a.Hex()
}
