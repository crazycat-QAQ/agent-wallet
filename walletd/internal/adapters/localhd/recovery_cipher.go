package localhd

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

type SeedRecoveryPackageCodec struct{}

var _ walletports.SeedRecoveryPackageCodec = SeedRecoveryPackageCodec{}

// Test entropy is private to this adapter; production has no injectable mode.
type recoveryEngine struct {
	entropy cryptoports.EntropySource
	now     func() time.Time
}

func fixedRecoveryEngine() recoveryEngine { return recoveryEngine{entropy.System{}, time.Now} }

func (SeedRecoveryPackageCodec) GenerateKey(ctx context.Context) (secretmodel.SecretBytes, error) {
	return fixedRecoveryEngine().generateKey(ctx)
}
func (SeedRecoveryPackageCodec) Seal(ctx context.Context, i walletmodel.LocalHDBackupIdentity, m walletmodel.ImportedMnemonicMaterial, key secretmodel.SecretBytes) (walletmodel.LocalHDRecoveryPackage, error) {
	return fixedRecoveryEngine().seal(ctx, i, m, key)
}
func (SeedRecoveryPackageCodec) Inspect(ctx context.Context, pkg walletmodel.LocalHDRecoveryPackage) (walletmodel.LocalHDBackupMetadata, error) {
	if ctx == nil {
		return walletmodel.LocalHDBackupMetadata{}, domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return walletmodel.LocalHDBackupMetadata{}, err
	}
	p, err := decodeRecoveryPacket(pkg.Bytes())
	if err != nil {
		return walletmodel.LocalHDBackupMetadata{}, err
	}
	if err = ctx.Err(); err != nil {
		return walletmodel.LocalHDBackupMetadata{}, err
	}
	return p.metadata, nil
}
func (SeedRecoveryPackageCodec) Open(ctx context.Context, pkg walletmodel.LocalHDRecoveryPackage, expected walletmodel.LocalHDBackupIdentity, key secretmodel.SecretBytes) (result walletmodel.ImportedMnemonicMaterial, err error) {
	defer func() {
		if recover() != nil {
			err = domaincore.ErrRecoveryPackageInvalid
		}
		err = hdError(err)
		if err != nil {
			clearRecoveryMaterial(result)
			result = walletmodel.ImportedMnemonicMaterial{}
		}
	}()
	if ctx == nil || key.Len() != walletmodel.RecoveryKeyBytes || expected.Validate() != nil {
		return result, domaincore.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	p, err := decodeRecoveryPacket(pkg.Bytes())
	if err != nil || p.metadata.Identity != expected {
		return result, domaincore.ErrRecoveryPackageInvalid
	}
	err = withRecoveryWrapper(key, p.salt, func(a cipher.AEAD) error {
		dek := make([]byte, 32)
		defer clear(dek)
		opened, e := a.Open(dek[:0], p.wrapNonce, p.wrappedDEK, recoveryWrapAAD(p.header, p.ciphertext))
		defer clear(opened)
		if e != nil || len(opened) != 32 {
			return domaincore.ErrRecoveryPackageInvalid
		}
		payload, e := chacha20poly1305.NewX(opened)
		if e != nil {
			return domaincore.ErrRecoveryPackageInvalid
		}
		work := make([]byte, len(p.ciphertext)-16)
		defer clear(work)
		plain, e := payload.Open(work[:0], p.payloadNonce, p.ciphertext, recoveryPayloadAAD(p.header))
		defer clear(plain)
		if e != nil {
			return domaincore.ErrRecoveryPackageInvalid
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		result, e = decodeRecoveryMaterial(plain, expected)
		return e
	})
	if err != nil {
		return result, err
	}
	return result, ctx.Err()
}

func (c recoveryEngine) read(raw []byte) error {
	if c.entropy == nil {
		return domaincore.ErrEntropyFailure
	}
	n, e := c.entropy.Read(raw)
	if e != nil || n != len(raw) {
		clear(raw)
		return domaincore.ErrEntropyFailure
	}
	return nil
}
func (c recoveryEngine) generateKey(ctx context.Context) (result secretmodel.SecretBytes, err error) {
	defer func() {
		if recover() != nil {
			err = domaincore.ErrEntropyFailure
		}
		err = hdError(err)
		if err != nil {
			result.Destroy()
			result = secretmodel.SecretBytes{}
		}
	}()
	if ctx == nil {
		return result, domaincore.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	var raw [32]byte
	defer clear(raw[:])
	if err = c.read(raw[:]); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	return secretmodel.NewSecretBytes(raw[:])
}

func (c recoveryEngine) seal(ctx context.Context, i walletmodel.LocalHDBackupIdentity, m walletmodel.ImportedMnemonicMaterial, key secretmodel.SecretBytes) (result walletmodel.LocalHDRecoveryPackage, err error) {
	defer func() {
		if recover() != nil {
			err = domaincore.ErrRecoveryPackageInvalid
		}
		err = hdError(err)
		if err != nil {
			result = walletmodel.LocalHDRecoveryPackage{}
		}
	}()
	if ctx == nil || key.Len() != walletmodel.RecoveryKeyBytes || i.Validate() != nil || c.now == nil {
		return result, domaincore.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	plain, err := encodeRecoveryMaterial(m, i)
	defer clear(plain)
	if err != nil {
		return result, err
	}
	var random [128]byte // ID16 + salt32 + wrapNonce24 + payloadNonce24 + DEK32.
	defer clear(random[:])
	if err = c.read(random[:]); err != nil {
		return result, err
	}
	metadata := walletmodel.LocalHDBackupMetadata{Version: walletmodel.LocalHDRecoveryVersion, Identity: i, PackageID: hex.EncodeToString(random[:16]), CreatedAt: c.now().UTC()}
	if metadata.Validate() != nil {
		return result, domaincore.ErrRecoveryPackageInvalid
	}
	header := encodeRecoveryHeader(metadata, random[16:48], random[48:72], random[72:96])
	a, err := chacha20poly1305.NewX(random[96:])
	if err != nil {
		return result, domaincore.ErrRecoveryPackageInvalid
	}
	ciphertext := a.Seal(nil, random[72:96], plain, recoveryPayloadAAD(header))
	err = withRecoveryWrapper(key, random[16:48], func(wrapper cipher.AEAD) error {
		wrapped := wrapper.Seal(nil, random[48:72], random[96:], recoveryWrapAAD(header, ciphertext))
		packet := append(header, wrapped...)
		packet = binary.BigEndian.AppendUint32(packet, uint32(len(ciphertext)))
		packet = append(packet, ciphertext...)
		if e := ctx.Err(); e != nil {
			return e
		}
		var e error
		result, e = walletmodel.NewLocalHDRecoveryPackage(packet)
		return e
	})
	if err != nil {
		return result, err
	}
	return result, ctx.Err()
}

func recoveryPayloadAAD(header []byte) []byte {
	return append([]byte("walletd/local-hd/recovery-payload/v1\x00"), header...)
}
func recoveryWrapAAD(header, ciphertext []byte) []byte {
	hash := sha256.Sum256(ciphertext)
	aad := append([]byte("walletd/local-hd/recovery-dek/v1\x00"), header...)
	return append(aad, hash[:]...)
}
func withRecoveryWrapper(key secretmodel.SecretBytes, salt []byte, use func(cipher.AEAD) error) error {
	return key.Use(func(raw []byte) error {
		if len(raw) != 32 || len(salt) != 32 {
			return domaincore.ErrRecoveryPackageInvalid
		}
		var derived [32]byte
		defer clear(derived[:])
		if _, err := io.ReadFull(hkdf.New(sha256.New, raw, salt, []byte("walletd/local-hd/recovery-wrap-key/v1")), derived[:]); err != nil {
			return domaincore.ErrRecoveryPackageInvalid
		}
		a, err := chacha20poly1305.NewX(derived[:])
		if err != nil {
			return domaincore.ErrRecoveryPackageInvalid
		}
		return use(a)
	})
}
