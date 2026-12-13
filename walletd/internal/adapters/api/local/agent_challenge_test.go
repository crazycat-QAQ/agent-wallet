//go:build linux || darwin

package local

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"testing"
	"time"
)

func TestBindingChallengeSingleUse(t *testing.T) {
	codec, _ := canonicalcbor.NewManagementCodec()
	pool := newChallengePool(codec)
	pub, key, _ := ed25519.GenerateKey(nil)
	id := identity.IdentityKeyID(identity.IdentityPublicKey(pub))
	ctx := context.WithValue(context.Background(), socketUIDKey{}, uint32(1001))
	c, e := pool.issue(ctx, "test", "A", "application", hex.EncodeToString(id[:]), time.Now().Add(time.Minute).UnixMilli())
	if e != nil {
		t.Fatal(e)
	}
	h, _ := codec.AgentChallengeHash("test", "A", id[:], c.Nonce, c.Issued, c.Expires, "application")
	sig := ed25519.Sign(key, h[:])
	for _, wrong := range []string{"", "other"} {
		if _, e = pool.consume(ctx, wrong, c.Nonce, sig, identity.IdentityPublicKey(pub)); e == nil {
			t.Fatal("wrong purpose/application")
		}
	}
	other := context.WithValue(ctx, socketUIDKey{}, uint32(1002))
	if _, e = pool.consume(other, "application", c.Nonce, sig, identity.IdentityPublicKey(pub)); e == nil {
		t.Fatal("wrong UID")
	}
	if _, e = pool.consume(ctx, "application", c.Nonce, sig, identity.IdentityPublicKey(pub)); e != nil {
		t.Fatal(e)
	}
	if _, e = pool.consume(ctx, "application", c.Nonce, sig, identity.IdentityPublicKey(pub)); e == nil {
		t.Fatal("replay")
	}
}

func TestDiscoveryConcurrentConsumption(t *testing.T) {
	codec, _ := canonicalcbor.NewManagementCodec()
	pool := newChallengePool(codec)
	pub, key, _ := ed25519.GenerateKey(nil)
	id := identity.IdentityKeyID(identity.IdentityPublicKey(pub))
	ctx := context.WithValue(context.Background(), socketUIDKey{}, uint32(11))
	c, e := pool.issue(ctx, "dev", "A", "", hex.EncodeToString(id[:]), time.Now().Add(time.Minute).UnixMilli())
	if e != nil {
		t.Fatal(e)
	}
	h, _ := codec.AgentChallengeHash("dev", "A", id[:], c.Nonce, c.Issued, c.Expires, "")
	sig := ed25519.Sign(key, h[:])
	used := make(chan bool, 2)
	for range 2 {
		go func() { _, e := pool.consume(ctx, "", c.Nonce, sig, identity.IdentityPublicKey(pub)); used <- e == nil }()
	}
	if (<-used) == (<-used) {
		t.Fatal("exactly one request should consume discovery challenge")
	}
	if _, e := newChallengePool(codec).consume(ctx, "", c.Nonce, sig, identity.IdentityPublicKey(pub)); e == nil {
		t.Fatal("restart")
	}
}
