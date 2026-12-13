//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"crypto/ed25519"
	requestauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

func authenticationPrivate(t *testing.T, marker byte) ed25519.PrivateKey {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{marker}, 32))
	t.Cleanup(func() { clear(key) })
	return key
}

func publicCredential(key ed25519.PrivateKey) identitymodel.CredentialKey {
	public := identitymodel.IdentityPublicKey(key[32:])
	return identitymodel.CredentialKey{PublicKey: public, KeyID: identitymodel.IdentityKeyID(public)}
}

func setRotationReplayStore(t *testing.T, s *CredentialRotations, store storageports.UnitOfWork) {
	t.Helper()
	var err error
	s.replay, err = requestauth.NewReplayGuard(store, requestauth.AuthenticationOptions{InstanceID: s.r.opts.InstanceID, NodeRole: s.r.identity.role})
	expect(t, err, nil)
}

func authorizationTarget(kind identitymodel.ResourceKind, wallet string) identitymodel.MessageResource {
	return identitymodel.MessageResource{Kind: kind, InstanceID: testInstance, WalletID: domaincore.WalletID(wallet)}
}
