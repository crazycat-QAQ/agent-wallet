package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"runtime"
	"testing"
)

func TestDeviceSeedLifecycle(t *testing.T) {
	for _, mode := range []string{"success", "cancel", "destroy", "failure", "panic", "goexit"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			seed := secret(t, bytes.Repeat([]byte{7}, 32))
			var retained []byte
			var result error
			done := make(chan struct{})
			go func() {
				defer close(done)
				if mode == "panic" {
					defer func() {
						if recover() == nil {
							t.Error("panic swallowed")
						}
					}()
				}
				result = useDeviceSeed(ctx, seed, func(private ed25519.PrivateKey, _ identitymodel.IdentityPublicKey) error {
					retained = private
					switch mode {
					case "cancel":
						cancel()
					case "destroy":
						seed.Destroy()
					case "failure":
						return errors.New("CANARY-private-key-material")
					case "panic":
						panic("test-only-panic")
					case "goexit":
						runtime.Goexit()
					}
					return nil
				})
			}()
			<-done
			if len(retained) != 64 || !bytes.Equal(retained, make([]byte, 64)) {
				t.Fatal("expanded private buffer retained")
			}
			switch mode {
			case "success":
				if result != nil || seed.Len() != 32 {
					t.Fatal("borrow ownership changed")
				}
			case "cancel":
				if result != context.Canceled {
					t.Fatalf("cancel result %v", result)
				}
			case "destroy":
				if result != domaincore.ErrIdentityKeyUnavailable {
					t.Fatal("revoked seed accepted")
				}
			case "failure":
				if result != domaincore.ErrIdentityOperationFailed || errors.Unwrap(result) != nil {
					t.Fatal("unsafe callback error leaked")
				}
			}
			if mode == "destroy" || mode == "panic" || mode == "goexit" {
				select {
				case <-seed.Cleared():
				default:
					t.Fatal("borrowed seed not cleared after abnormal exit")
				}
			}
		})
	}
}

func TestSeedAndContextRejections(t *testing.T) {
	a, c := fixture(t)
	all := vectors(t)
	peer := decodeMessage(t, c, all.Messages[len(all.Messages)-1]).(identitymodel.SignedPeerEnvelope)
	for _, n := range []int{1, 31, 33, 64} {
		seed := secret(t, bytes.Repeat([]byte{9}, n))
		if pub, err := a.PublicKeyFromDeviceSeed(context.Background(), seed); pub != (identitymodel.IdentityPublicKey{}) || err != domaincore.ErrIdentityKeyUnavailable {
			t.Fatalf("seed size %d admitted", n)
		}
		if sig, err := a.SignPeerEnvelope(context.Background(), seed, peer.Message); sig != (identitymodel.SignedPeerEnvelope{}) || err != domaincore.ErrIdentityKeyUnavailable {
			t.Fatal("invalid seed signed")
		}
	}
	seed := secret(t, decodeHex(t, all.Keys[2].SeedHex))
	seed.Destroy()
	if pub, err := a.PublicKeyFromDeviceSeed(context.Background(), seed); pub != (identitymodel.IdentityPublicKey{}) || err != domaincore.ErrIdentityKeyUnavailable {
		t.Fatal("destroyed seed admitted")
	}
	seed = secret(t, decodeHex(t, all.Keys[2].SeedHex))
	err := seed.Use(func([]byte) error {
		_, err := a.PublicKeyFromDeviceSeed(context.Background(), seed)
		if err != domaincore.ErrIdentityKeyUnavailable {
			t.Error("overlapping seed borrow admitted")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sig, err := a.SignPeerEnvelope(ctx, seed, peer.Message); sig != (identitymodel.SignedPeerEnvelope{}) || err != context.Canceled {
		t.Fatal("cancelled call signed")
	}
	if _, err := a.PublicKeyFromDeviceSeed(nil, seed); err != domaincore.ErrInvalidArgument {
		t.Fatal("nil context accepted")
	}
	pub, _ := a.ParsePublicKey(decodeHex(t, all.Keys[2].PublicKeyHex))
	if err := a.VerifyPeerEnvelope(ctx, pub, peer); err != context.Canceled {
		t.Fatal("cancelled verify accepted")
	}
	peer.Message.Header.KeyID[0] ^= 1
	if sig, err := a.SignPeerEnvelope(context.Background(), seed, peer.Message); sig != (identitymodel.SignedPeerEnvelope{}) || err != domaincore.ErrIdentityKeyMismatch {
		t.Fatal("wrong key ID signed")
	}
	for _, empty := range []*Ed25519{nil, {}} {
		if _, err := empty.ParsePublicKey(pub[:]); err != domaincore.ErrIdentityUnavailable {
			t.Fatal("nil adapter parsed")
		}
		if id, err := empty.KeyID(pub); id != (identitymodel.SigningKeyID{}) || err != domaincore.ErrIdentityUnavailable {
			t.Fatal("nil adapter ID")
		}
		if _, err := empty.PublicKeyFromDeviceSeed(context.Background(), seed); err != domaincore.ErrIdentityUnavailable {
			t.Fatal("nil adapter derived")
		}
		if _, err := empty.SignPeerEnvelope(context.Background(), seed, peer.Message); err != domaincore.ErrIdentityUnavailable {
			t.Fatal("nil adapter signed")
		}
		for _, v := range all.Messages {
			if err := verify(empty, context.Background(), pub, decodeMessage(t, c, v)); err != domaincore.ErrIdentityUnavailable {
				t.Fatal("nil adapter verified")
			}
		}
	}
	if a, err := New(nil); a != nil || err != domaincore.ErrInvalidArgument {
		t.Fatal("nil codec accepted")
	}
	var nilCodec *canonicalcbor.Codec
	if a, err := New(nilCodec); a != nil || err != domaincore.ErrInvalidArgument {
		t.Fatal("typed nil codec accepted")
	}
}

type brokenCodec struct {
	protocolports.CanonicalCodec
	err    error
	cancel context.CancelFunc
	zero   bool
}

func (b brokenCodec) digest() (identitymodel.MessageDigest, error) {
	if b.cancel != nil {
		b.cancel()
	}
	if b.zero {
		return identitymodel.MessageDigest{}, nil
	}
	return identitymodel.MessageDigest{7}, b.err
}

func (b brokenCodec) HashAgentRequest(identitymodel.AgentRequest) (identitymodel.MessageDigest, error) {
	return b.digest()
}

func (b brokenCodec) HashOwnerCommand(identitymodel.OwnerCommand) (identitymodel.MessageDigest, error) {
	return b.digest()
}

func (b brokenCodec) HashRecoveryCommand(identitymodel.RecoveryCommand) (identitymodel.MessageDigest, error) {
	return b.digest()
}

func (b brokenCodec) HashPeerEnvelope(identitymodel.PeerEnvelope) (identitymodel.MessageDigest, error) {
	return b.digest()
}

func TestCodecFailureIsSanitizedBeforePrivateKeyUse(t *testing.T) {
	a, c := fixture(t)
	all := vectors(t)
	canary := errors.New("CANARY-secret-seed-in-error")
	for _, failure := range []error{canary, fmt.Errorf("private-context: %w", canary), errors.Join(canary, domaincore.ErrInvalidArgument)} {
		broken, _ := New(brokenCodec{CanonicalCodec: c, err: failure})
		for _, v := range all.Messages {
			pub, _ := a.ParsePublicKey(decodeHex(t, all.Keys[v.KeyIndex].PublicKeyHex))
			message := decodeMessage(t, c, v)
			err := verify(broken, context.Background(), pub, message)
			if err != domaincore.ErrIdentityOperationFailed || errors.Is(err, canary) || errors.Unwrap(err) != nil {
				t.Fatal("codec error leaked")
			}
			if peer, ok := message.(identitymodel.SignedPeerEnvelope); ok {
				seed := secret(t, decodeHex(t, all.Keys[2].SeedHex))
				result, err := broken.SignPeerEnvelope(context.Background(), seed, peer.Message)
				if err != domaincore.ErrIdentityOperationFailed || result != (identitymodel.SignedPeerEnvelope{}) || seed.Len() != 32 {
					t.Fatal("hash failure published a result or touched seed")
				}
			}
		}
	}
	peer := decodeMessage(t, c, all.Messages[len(all.Messages)-1]).(identitymodel.SignedPeerEnvelope)
	seed := secret(t, decodeHex(t, all.Keys[2].SeedHex))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broken, _ := New(brokenCodec{CanonicalCodec: c, cancel: cancel})
	if value, err := broken.SignPeerEnvelope(ctx, seed, peer.Message); err != context.Canceled || value != (identitymodel.SignedPeerEnvelope{}) {
		t.Fatal("late cancellation published signature")
	}
	zero, _ := New(brokenCodec{CanonicalCodec: c, zero: true})
	if value, err := zero.SignPeerEnvelope(context.Background(), seed, peer.Message); err != domaincore.ErrIdentityOperationFailed || value != (identitymodel.SignedPeerEnvelope{}) {
		t.Fatal("empty codec hash signed")
	}
}
