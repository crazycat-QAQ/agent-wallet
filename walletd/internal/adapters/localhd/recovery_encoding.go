package localhd

import (
	"encoding/binary"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

const recoveryMagic = "walletd/local-hd/recovery\x00"
const recoveryProfile = "xchacha20poly1305-hkdf-sha256/raw32/v1"
const recoveryMaterialMagic = "walletd/local-hd/recovery-material/v1\x00"

type recoveryPacket struct {
	metadata                      walletmodel.LocalHDBackupMetadata
	header                        []byte
	salt, wrapNonce, payloadNonce []byte
	wrappedDEK, ciphertext        []byte
}

func appendRecoveryText(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(s)))
	return append(buf, s...)
}

func encodeRecoveryHeader(m walletmodel.LocalHDBackupMetadata, salt, wrapNonce, payloadNonce []byte) []byte {
	b := append([]byte(recoveryMagic), 0, 0, 0, 1)
	i := m.Identity
	for _, s := range []string{recoveryProfile, m.PackageID, m.CreatedAt.UTC().Format(time.RFC3339Nano), string(i.Binding.Ref.InstanceID), string(i.Binding.Ref.WalletID), i.Binding.KeyRef, i.Environment, i.BackendID, i.Root.Curve, i.Encoding.Wordlist, walletmodel.BIP39NormalizationProfile} {
		b = appendRecoveryText(b, s)
	}
	b = binary.BigEndian.AppendUint32(b, i.Encoding.Version)
	b = append(b, i.Root.PublicKey[:]...)
	b = append(b, i.Root.ChainCode[:]...)
	if i.HasPassphrase {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	b = append(b, salt...)
	b = append(b, wrapNonce...)
	b = append(b, payloadNonce...)
	return b
}

type recoveryReader struct {
	raw    []byte
	failed bool
}

func (r *recoveryReader) take(n int) []byte {
	if r.failed || n < 0 || n > len(r.raw) {
		r.failed = true
		return nil
	}
	b := r.raw[:n]
	r.raw = r.raw[n:]
	return b
}
func (r *recoveryReader) u32() uint32 {
	b := r.take(4)
	if len(b) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
func (r *recoveryReader) text() string {
	b := r.take(2)
	if len(b) != 2 {
		return ""
	}
	n := int(binary.BigEndian.Uint16(b))
	if n > 256 {
		r.failed = true
		return ""
	}
	return string(r.take(n))
}

func decodeRecoveryPacket(raw []byte) (p recoveryPacket, err error) {
	if len(raw) == 0 || len(raw) > walletmodel.MaxLocalHDRecoveryPackageBytes {
		return p, domaincore.ErrRecoveryPackageInvalid
	}
	r := recoveryReader{raw: raw}
	if string(r.take(len(recoveryMagic))) != recoveryMagic || r.u32() != walletmodel.LocalHDRecoveryVersion || r.text() != recoveryProfile {
		return p, domaincore.ErrRecoveryPackageInvalid
	}
	m := walletmodel.LocalHDBackupMetadata{Version: walletmodel.LocalHDRecoveryVersion, PackageID: r.text()}
	stamp := r.text()
	m.CreatedAt, err = time.Parse(time.RFC3339Nano, stamp)
	if err != nil || m.CreatedAt.UTC().Format(time.RFC3339Nano) != stamp {
		return p, domaincore.ErrRecoveryPackageInvalid
	}
	i := &m.Identity
	i.Binding.Ref.InstanceID = domaincore.InstanceID(r.text())
	i.Binding.Ref.WalletID = domaincore.WalletID(r.text())
	i.Binding.KeyRef = r.text()
	i.Environment = r.text()
	i.BackendID = r.text()
	i.Root.Curve = r.text()
	i.Encoding.Wordlist = r.text()
	if r.text() != walletmodel.BIP39NormalizationProfile {
		return p, domaincore.ErrRecoveryPackageInvalid
	}
	i.Encoding.Version = r.u32()
	copy(i.Root.PublicKey[:], r.take(33))
	copy(i.Root.ChainCode[:], r.take(32))
	flag := r.take(1)
	if len(flag) != 1 || flag[0] > 1 {
		return p, domaincore.ErrRecoveryPackageInvalid
	}
	i.HasPassphrase = flag[0] == 1
	p.salt = r.take(32)
	p.wrapNonce = r.take(24)
	p.payloadNonce = r.take(24)
	p.header = raw[:len(raw)-len(r.raw)]
	p.wrappedDEK = r.take(48)
	n := r.u32()
	if n < 16 || n > 8192 {
		return recoveryPacket{}, domaincore.ErrRecoveryPackageInvalid
	}
	p.ciphertext = r.take(int(n))
	if r.failed || len(r.raw) != 0 || m.Validate() != nil {
		return recoveryPacket{}, domaincore.ErrRecoveryPackageInvalid
	}
	p.metadata = m
	return p, nil
}

func encodeRecoveryMaterial(m walletmodel.ImportedMnemonicMaterial, identity walletmodel.LocalHDBackupIdentity) (buf []byte, err error) {
	if m.Encoding != identity.Encoding || m.Seed.Len() != 64 || (m.Entropy.Len() != 16 && m.Entropy.Len() != 32) || (m.Passphrase != nil) != identity.HasPassphrase {
		return nil, domaincore.ErrRecoveryPackageInvalid
	}
	// Preallocate the complete buffer so append cannot leave old plaintext
	// backing arrays behind. No mnemonic string or generic serialization.
	phraseLen := 0
	if m.Passphrase != nil {
		phraseLen = m.Passphrase.Len()
		if phraseLen == 0 || phraseLen > walletmodel.MaxBIP39PassphraseBytes {
			return nil, domaincore.ErrRecoveryPackageInvalid
		}
	}
	buf = make([]byte, 0, len(recoveryMaterialMagic)+64+2+m.Entropy.Len()+4+phraseLen)
	completed := false
	defer func() {
		if !completed || err != nil {
			clear(buf)
			buf = nil
		}
	}()
	buf = append(buf, recoveryMaterialMagic...)
	err = m.Seed.Use(func(raw []byte) error {
		if len(raw) != 64 {
			return domaincore.ErrRecoveryPackageInvalid
		}
		buf = append(buf, raw...)
		return nil
	})
	if err != nil {
		return buf, err
	}
	err = m.Entropy.Use(func(raw []byte) error {
		if len(raw) != 16 && len(raw) != 32 {
			return domaincore.ErrRecoveryPackageInvalid
		}
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(raw)))
		buf = append(buf, raw...)
		return nil
	})
	if err != nil {
		return buf, err
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(phraseLen))
	if m.Passphrase != nil {
		err = m.Passphrase.Use(func(raw []byte) error {
			if len(raw) != phraseLen {
				return domaincore.ErrRecoveryPackageInvalid
			}
			buf = append(buf, raw...)
			return nil
		})
	}
	completed = err == nil
	return buf, err
}

func decodeRecoveryMaterial(raw []byte, i walletmodel.LocalHDBackupIdentity) (m walletmodel.ImportedMnemonicMaterial, err error) {
	completed := false
	defer func() {
		if !completed || err != nil {
			clearRecoveryMaterial(m)
			m = walletmodel.ImportedMnemonicMaterial{}
		}
	}()
	r := recoveryReader{raw: raw}
	if string(r.take(len(recoveryMaterialMagic))) != recoveryMaterialMagic {
		return m, domaincore.ErrRecoveryPackageInvalid
	}
	seed := r.take(64)
	n := r.take(2)
	if len(n) != 2 {
		return m, domaincore.ErrRecoveryPackageInvalid
	}
	entropyLen := int(binary.BigEndian.Uint16(n))
	if entropyLen != 16 && entropyLen != 32 {
		return m, domaincore.ErrRecoveryPackageInvalid
	}
	entropy := r.take(entropyLen)
	phraseLen := r.u32()
	if phraseLen > walletmodel.MaxBIP39PassphraseBytes || (phraseLen != 0) != i.HasPassphrase {
		return m, domaincore.ErrRecoveryPackageInvalid
	}
	phrase := r.take(int(phraseLen))
	if r.failed || len(r.raw) != 0 {
		return m, domaincore.ErrRecoveryPackageInvalid
	}
	m.Encoding = i.Encoding
	m.Seed, err = secretmodel.NewSecretBytes(seed)
	if err != nil {
		return m, err
	}
	m.Entropy, err = secretmodel.NewSecretBytes(entropy)
	if err != nil {
		return m, err
	}
	if phraseLen != 0 {
		var p secretmodel.SecretBytes
		p, err = secretmodel.NewSecretBytes(phrase)
		m.Passphrase = &p
	}
	completed = err == nil
	return m, err
}

func clearRecoveryMaterial(m walletmodel.ImportedMnemonicMaterial) {
	m.Destroy()
	<-m.Seed.Cleared()
	<-m.Entropy.Cleared()
	<-m.Mnemonic.Cleared()
	if m.Passphrase != nil {
		<-m.Passphrase.Cleared()
	}
}
