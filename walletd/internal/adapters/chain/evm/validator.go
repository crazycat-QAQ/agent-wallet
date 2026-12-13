package evm

import (
	"context"
	"encoding/hex"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	chainports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/chain"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

// Validator is stateless, with fixed rules and no RPC/private material.
type Validator struct{}

func (Validator) Descriptor() domainchain.Descriptor { return domainevm.Descriptor() }

func (Validator) ValidateChain(ctx context.Context, ref domainchain.Ref) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if err := domainevm.ValidateChain(ref); err != nil {
		return err
	}
	return validContext(ctx)
}

func (Validator) CheckKeyCompatibility(ctx context.Context, caps domainchain.KeyCapabilities, request domainchain.DerivationRequest) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if err := domainevm.CheckKeyCompatibility(caps, request); err != nil {
		return err
	}
	return validContext(ctx)
}

// ParseAddress validates length/hex BEFORE conversion: Geth's permissive
// HexToAddress/BytesToAddress may otherwise pad or truncate malformed input.
// All-lower/all-upper hex is accepted; mixed case must have EIP-55 checksum.
func (Validator) ParseAddress(ctx context.Context, text string) (domainevm.Address, error) {
	if err := validContext(ctx); err != nil {
		return domainevm.Address{}, err
	}
	if len(text) != 42 || text[:2] != "0x" {
		return domainevm.Address{}, domaincore.ErrInvalidArgument
	}
	var value [20]byte
	if _, err := hex.Decode(value[:], []byte(text[2:])); err != nil {
		return domainevm.Address{}, domaincore.ErrInvalidArgument
	}
	body := text[2:]
	if body != strings.ToLower(body) && body != strings.ToUpper(body) && common.Address(value).Hex() != text {
		return domainevm.Address{}, domaincore.ErrInvalidArgument
	}
	if err := validContext(ctx); err != nil {
		return domainevm.Address{}, err
	}
	return domainevm.NewAddress(value), nil
}

func (Validator) ValidateNative(ctx context.Context, intent domainevm.EVMNativeTransferIntent) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if err := intent.Validate(); err != nil {
		return err
	}
	return validContext(ctx)
}

func (Validator) ValidateERC20(ctx context.Context, intent domainevm.ERC20TransferIntent) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if err := intent.Validate(); err != nil {
		return err
	}
	return validContext(ctx)
}

func (Validator) ValidateTrustedContractCall(ctx context.Context, intent domainevm.EVMTrustedContractCallIntent) error {
	if err := validContext(ctx); err != nil {
		return err
	}
	if err := intent.Validate(); err != nil {
		return err
	}
	return validContext(ctx)
}

func validContext(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	return ctx.Err()
}

var _ chainports.Profile = Validator{}
var _ evmports.IntentValidator = Validator{}
