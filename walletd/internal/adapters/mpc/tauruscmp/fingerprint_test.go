package tauruscmp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"os"
	"testing"
)

func TestBothPartiesMatchIndependentConfigFingerprint(t *testing.T) {
	ctx := context.Background()
	scope := testScope()
	configs := publicConfigs(t)
	raw, e := os.ReadFile("testdata/fingerprint.json")
	if e != nil {
		t.Fatal(e)
	}
	var vector struct{ Root, Chain, ID string }
	if e = json.Unmarshal(raw, &vector); e != nil {
		t.Fatal(e)
	}
	for i, role := range []core.NodeRole{core.RoleLocal, core.RolePolicy} {
		scope.Role = role
		blob, info, e := encodeConfig(ctx, scope, configs[i])
		if e != nil {
			t.Fatal(e)
		}
		defer blob.Destroy()
		if hex.EncodeToString(info.ConfigID[:]) != vector.ID || hex.EncodeToString(info.RootPublicKey[:]) != vector.Root || hex.EncodeToString(info.ChainKeyHash[:]) != vector.Chain {
			t.Fatal("common public data disagrees with independent vector")
		}
		restored, e := InspectActiveConfig(ctx, scope, blob, info.ConfigID)
		if e != nil || restored != info {
			t.Fatal("known config did not restore", e)
		}
		if _, e = InspectActiveConfig(ctx, scope, blob, identity.MessageDigest{9}); e == nil {
			t.Fatal("wrong active config accepted")
		}
		configs[i].RID[0] ^= 1
		updated, e := inspectNative(scope, configs[i])
		if e != nil || updated.ConfigID == info.ConfigID || updated.RootPublicKey != info.RootPublicKey {
			t.Fatal("config generation did not affect fingerprint")
		}
	}
}
