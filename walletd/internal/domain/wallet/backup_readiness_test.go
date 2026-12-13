package wallet

import (
	"testing"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func TestBackupVerificationShapeAndIdentityCommitments(t *testing.T) {
	at := time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)
	creation := LocalHDCreation{Binding: RootKeyBinding{Ref: domaincore.WalletRef{InstanceID: "instance", WalletID: "wallet"}, KeyRef: "root"}, CreationID: "create", Kind: LocalHDImport, CreatedAt: at}
	identity := LocalHDBackupIdentity{Binding: creation.Binding, Environment: "test", BackendID: LocalHDBackendID, Root: LocalHDRootIdentity{Curve: LocalHDCurve, PublicKey: [33]byte{2, 1}, ChainCode: [32]byte{9}}, Encoding: MnemonicFormat{Wordlist: BIP39EnglishWordlist, Version: 1}}
	v := LocalHDBackupVerification{Creation: creation, VerificationID: "verify", Backup: LocalHDBackupMetadata{Version: 1, Identity: identity, PackageID: "package", CreatedAt: at}, PackageHash: [32]byte{1}, SourceHash: [32]byte{2}, DataKeyVersion: 1, SourceWalletVersion: 2, ReadyWalletVersion: 3, SourceOperationVersion: 3, ReadyOperationVersion: 4, VerifiedAt: at}
	if v.Validate() != nil {
		t.Fatal("valid checkpoint shape rejected")
	}
	for _, change := range []func(*LocalHDBackupVerification){func(x *LocalHDBackupVerification) { x.PackageHash = [32]byte{} }, func(x *LocalHDBackupVerification) { x.SourceHash = [32]byte{} }, func(x *LocalHDBackupVerification) { x.ReadyWalletVersion++ }, func(x *LocalHDBackupVerification) { x.ReadyOperationVersion++ }, func(x *LocalHDBackupVerification) {
		x.SourceWalletVersion = domaincore.StateVersion(domaincore.MaxVersion)
		x.ReadyWalletVersion = x.SourceWalletVersion + 1
	}, func(x *LocalHDBackupVerification) { x.Backup.Identity.Binding.KeyRef = "other" }, func(x *LocalHDBackupVerification) { x.VerifiedAt = at.Add(-time.Second) }} {
		bad := v
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("invalid checkpoint accepted")
		}
	}
	h, e := identity.Hash()
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*LocalHDBackupIdentity){func(i *LocalHDBackupIdentity) { i.Binding.KeyRef = "other" }, func(i *LocalHDBackupIdentity) { i.Environment = "other" }, func(i *LocalHDBackupIdentity) { i.Root.ChainCode[0] ^= 1 }, func(i *LocalHDBackupIdentity) { i.Root.PublicKey[1] ^= 1 }, func(i *LocalHDBackupIdentity) { i.HasPassphrase = true }} {
		i := identity
		change(&i)
		changed, e := i.Hash()
		if e != nil || changed == h {
			t.Fatal("identity commitment omitted a binding")
		}
	}
}
