//go:build linux || darwin

package keyruntime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"testing"
)

func TestQuotaRuntimeRealEncryptedDeviceAndSeal(t *testing.T) {
	ctx := context.Background()
	r, store, req, initial := deviceRuntimeFixture(t, true, core.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	c, e := canonical.NewAuthorizationCodec()
	expect(t, e, nil)
	sig, e := crypt.NewAuthorizationSignatures(c)
	expect(t, e, nil)
	access, e := NewQuotaRuntime(r, sig)
	expect(t, e, nil)
	session, e := access.BeginQuota(ctx, lease)
	expect(t, e, nil)
	defer session.Close()
	if _, e = json.Marshal(session); !errors.Is(e, core.ErrSecretEncoding) {
		t.Fatal("session serialized")
	}
	var v []struct{ Body string }
	raw, e := os.ReadFile("../../../../protocol/testdata/authorization-v1/vectors.json")
	expect(t, e, nil)
	expect(t, json.Unmarshal(raw, &v), nil)
	body, e := hex.DecodeString(v[0].Body)
	expect(t, e, nil)
	receipt, e := c.DecodeAuthorization(body)
	expect(t, e, nil)
	receipt.Authority = session.Identity()
	expect(t, store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		signed, e := session.SignAuthorization(tx.Context(), tx, receipt)
		if e != nil {
			return e
		}
		if e = sig.VerifyAuthorization(ctx, initial.Identity.DevicePublicKey, signed); e != nil {
			return e
		}
		if sig.VerifyAuthorization(ctx, initial.Identity.AuditPublicKey, signed) == nil {
			t.Fatal("audit key accepted")
		}
		return nil
	}), nil)
	session.Close()
	expect(t, r.InstanceLocker().Seal(ctx, testInstance), nil)
	_, e = access.BeginQuota(ctx, lease)
	if e == nil {
		t.Fatal("sealed lease accepted")
	}
}

func TestExposureRuntimeRealEncryptedDeviceAndSeal(t *testing.T) {
	ctx := context.Background()
	r, store, req, initial := deviceRuntimeFixture(t, true, core.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	c, e := canonical.NewExposureCodec()
	expect(t, e, nil)
	sig, e := crypt.NewExposureSignatures(c)
	expect(t, e, nil)
	access, e := NewExposureRuntime(r, sig)
	expect(t, e, nil)
	session, e := access.BeginExposure(ctx, lease)
	expect(t, e, nil)
	defer session.Close()
	if _, e = json.Marshal(session); !errors.Is(e, core.ErrSecretEncoding) {
		t.Fatal("session serialized")
	}
	var v []struct{ Body string }
	raw, e := os.ReadFile("../../../../protocol/testdata/exposure-v1/vectors.json")
	expect(t, e, nil)
	expect(t, json.Unmarshal(raw, &v), nil)
	body, e := hex.DecodeString(v[0].Body)
	expect(t, e, nil)
	receipt, e := c.DecodeExposure(body)
	expect(t, e, nil)
	receipt.Authority = session.Identity()
	expect(t, store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		signed, e := session.SignExposure(tx.Context(), tx, receipt)
		if e != nil {
			return e
		}
		if e = sig.VerifyExposure(ctx, initial.Identity.DevicePublicKey, signed); e != nil {
			return e
		}
		if sig.VerifyExposure(ctx, initial.Identity.AuditPublicKey, signed) == nil {
			t.Fatal("audit key accepted")
		}
		return nil
	}), nil)
	session.Close()
	expect(t, r.InstanceLocker().Seal(ctx, testInstance), nil)
	_, e = access.BeginExposure(ctx, lease)
	if e == nil {
		t.Fatal("sealed exposure signed")
	}
}
