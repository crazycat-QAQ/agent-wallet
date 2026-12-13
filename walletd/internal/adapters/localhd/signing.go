package localhd

import (
	"context"
	"crypto/ecdsa"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	signingports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

var _ signingports.PlanSigner = Secp256k1Signer{}

func (s Secp256k1Signer) SignApprovedPlan(ctx context.Context, root walletmodel.RootKeyHandle, execution signingmodel.Execution) (result signingmodel.SignatureResult, err error) {
	defer func() {
		if recover() != nil {
			err = domaincore.ErrSigningUnavailable
		}
		err = hdError(err)
		if err != nil {
			result = signingmodel.SignatureResult{}
		}
	}()
	h, ok := root.(*rootKeyHandle)
	if ctx == nil || !ok || h == nil || h.hdKeyLife == nil || execution == nil || execution.Context() == nil {
		return result, domaincore.ErrInvalidArgument
	}
	input, commit := execution.Input(), execution.GateCommit()
	if input.ValidateLocalHD() != nil || input.Root != h.binding || commit.Approved.Input != input || commit.Approved.Root.Root != h.identity ||
		commit.ValidateFor(commit.Approved, commit.SigningAttemptID, time.Now()) != nil {
		return result, domaincore.ErrSigningInputMismatch
	}
	ctx, cancel := context.WithTimeout(ctx, hdHandleTimeout)
	defer cancel()
	ctx, cancelExpiry := context.WithDeadline(ctx, commit.Approved.ExpiresAt)
	defer cancelExpiry()
	executionContext := execution.Context()
	stop := context.AfterFunc(executionContext, cancel)
	defer stop()
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := executionContext.Err(); e != nil {
			return e
		}
		if execution.Input() != input || execution.GateCommit() != commit {
			return domaincore.ErrSigningInputMismatch
		}
		if e := execution.Check(ctx); e != nil {
			return e
		}
		// A provider may change while Check is running. Getters are facts, not
		// authority; the trusted execution must still verify its actual gate.
		if execution.Input() != input || execution.GateCommit() != commit {
			return domaincore.ErrSigningInputMismatch
		}
		if e := executionContext.Err(); e != nil {
			return e
		}
		return ctx.Err()
	}
	if err = check(); err != nil {
		return result, err
	}
	err = (BIP32Deriver{}).DerivePrivateHandle(ctx, h, input.DerivationPath, func(handle walletmodel.ChildKeyHandle) error {
		child, ok := handle.(*childKeyHandle)
		if !ok || child == nil || child.binding != (walletmodel.ChildKeyBinding{Root: input.Root, Path: input.DerivationPath}) {
			return domaincore.ErrSigningInputMismatch
		}
		return child.use(ctx, func(node *hdkeychain.ExtendedKey) error {
			if e := check(); e != nil {
				return e
			}
			return withSigningKey(node, func(key *ecdsa.PrivateKey, public [33]byte) error {
				// Recheck after conversion, immediately before private signing.
				if e := check(); e != nil {
					return e
				}
				representative := signingRepresentative(input.SigningDigest)
				sig, e := ethcrypto.Sign(representative[:], key)
				defer clear(sig)
				if e != nil || len(sig) != 65 {
					return domaincore.ErrSigningUnavailable
				}
				var encoded [65]byte
				copy(encoded[:], sig)
				// Geth generates low-S. Reject unexpected output rather than
				// silently changing S without its matching recovery bit.
				if e = s.Verify(ctx, input.SigningDigest, public, encoded); e != nil {
					return e
				}
				if e = check(); e != nil {
					return e
				}
				result = signingmodel.SignatureResult{Input: input, Algorithm: signingmodel.AlgorithmECDSASecp256k1, PublicKey: public, Signature: encoded}
				return nil
			})
		})
	})
	if err != nil {
		return result, err
	}
	if err = check(); err != nil {
		return result, err
	}
	return result, result.ValidateFor(input)
}

// The only raw-private-key conversion lives inside this adapter. Every owned
// scalar buffer and big.Int limb is cleared on normal, error and panic exits.
// This cannot erase all temporary copies inside the SDK, compiler, GC or OS.
func withSigningKey(node *hdkeychain.ExtendedKey, use func(*ecdsa.PrivateKey, [33]byte) error) error {
	if node == nil || !node.IsPrivate() || use == nil {
		return domaincore.ErrKeyDerivation
	}
	private, err := node.ECPrivKey()
	if private != nil {
		defer private.Zero()
	}
	if err != nil || private == nil || private.Key.IsZero() {
		return domaincore.ErrKeyDerivation
	}
	raw := private.Serialize()
	defer clear(raw)
	if len(raw) != 32 {
		return domaincore.ErrKeyDerivation
	}
	key, err := ethcrypto.ToECDSA(raw)
	if key != nil && key.D != nil {
		defer func() { clear(key.D.Bits()); key.D.SetInt64(0) }()
	}
	if err != nil || key == nil {
		return domaincore.ErrKeyDerivation
	}
	encoded := private.PubKey().SerializeCompressed()
	if len(encoded) != 33 {
		return domaincore.ErrKeyDerivation
	}
	var public [33]byte
	copy(public[:], encoded)
	return use(key, public)
}
