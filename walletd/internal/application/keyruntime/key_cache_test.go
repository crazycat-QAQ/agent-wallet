package keyruntime

import (
	"bytes"
	"context"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"testing"
	"time"
)

func TestKeyCacheResourceBounds(t *testing.T) {
	cache := newKeyCache("instance-1")
	ctx := context.Background()
	add := func(scope secretmodel.SecretScope, token [32]byte) *cachedKey {
		t.Helper()
		a, err := cache.begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		key, err := secretmodel.NewSecretBytes(bytes.Repeat([]byte{1}, 32))
		if err != nil {
			t.Fatal(err)
		}
		p := secretmodel.UnlockPolicy{Duration: time.Hour, Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed}}
		if scope.Kind == secretmodel.ScopeInstance {
			p.Purposes = []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}
		}
		e, err := cache.publish(a, secretmodel.DataKeyContext{Scope: scope, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1}, 1, 1, token, p, key)
		cache.finish(a)
		if err != nil {
			key.Destroy()
			t.Fatal(err)
		}
		return e
	}
	root := add(cache.rootScope(), [32]byte{255})
	var attempts []*unlockAttempt
	for i := 0; i < maxPendingUnlocks; i++ {
		a, err := cache.begin(ctx, secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: cache.id, WalletID: domaincore.WalletID(fmt.Sprintf("pending-%d", i))})
		if err != nil {
			t.Fatal(err)
		}
		attempts = append(attempts, a)
	}
	_, err := cache.begin(ctx, secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: cache.id, WalletID: "too-many"})
	if err != domaincore.ErrUnlockLimit {
		t.Fatal("pending bound")
	}
	for _, a := range attempts {
		cache.finish(a)
	}
	for i := 0; i < maxCachedWallets; i++ {
		add(secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: cache.id, WalletID: domaincore.WalletID(fmt.Sprintf("wallet-%d", i))}, [32]byte{byte(i + 1)})
	}
	_, err = cache.begin(ctx, secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: cache.id, WalletID: "overflow"})
	if err != domaincore.ErrUnlockLimit {
		t.Fatal("cache bound")
	}
	var borrows []*cacheBorrow
	for i := 0; i < 256; i++ {
		b, err := cache.borrow(ctx, cache.rootScope(), root.token)
		if err != nil {
			t.Fatal(err)
		}
		borrows = append(borrows, b)
	}
	_, err = cache.borrow(ctx, cache.rootScope(), root.token)
	if err != domaincore.ErrUnlockLimit {
		t.Fatal("borrow bound")
	}
	for _, b := range borrows {
		b.release()
	}
	if err := cache.close(ctx); err != nil {
		t.Fatal(err)
	}
	if root.key.Len() != 0 || len(cache.entries) != 0 || len(cache.retired) != 0 {
		t.Fatal("cache not drained")
	}
}

func TestProcessUnsealKeepsWalletExpiryIndependent(t *testing.T) {
	ctx := context.Background()
	cache := newKeyCache("A")
	defer cache.close(ctx)
	open := func(scope secretmodel.SecretScope, policy secretmodel.UnlockPolicy, token byte) *cachedKey {
		t.Helper()
		a, err := cache.begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer cache.finish(a)
		key := testSecret(t, string(bytes.Repeat([]byte{token}, 32)))
		e, err := cache.publish(a, secretmodel.DataKeyContext{Scope: scope, Environment: "test", NodeRole: domaincore.RoleLocal, DataKeyVersion: 1}, 1, 1, [32]byte{token}, policy, key)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	root := open(cache.rootScope(), secretmodel.UnlockPolicy{UntilSealed: true}, 1)
	wallet := secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: "A", WalletID: "W1"}
	w := open(wallet, secretmodel.UnlockPolicy{Duration: time.Hour}, 2)
	if !root.expires.IsZero() || root.timer != nil || w.expires.IsZero() || w.timer == nil {
		t.Fatal("incorrect lease lifetime")
	}
	cache.mu.Lock()
	w.expires = time.Now().Add(-time.Second)
	cache.mu.Unlock()
	if active, _ := cache.current(wallet); active != nil {
		t.Fatal("expired wallet is active")
	}
	if active, _ := cache.current(cache.rootScope()); active != root {
		t.Fatal("wallet expiry sealed instance")
	}
	if err := cache.lock(ctx, cache.rootScope()); err != nil {
		t.Fatal(err)
	}
	if active, _ := cache.current(cache.rootScope()); active != nil {
		t.Fatal("explicit seal left instance active")
	}
}
