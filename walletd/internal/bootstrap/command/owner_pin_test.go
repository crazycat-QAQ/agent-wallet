//go:build linux || darwin

package command

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"os"
	"strconv"
	"testing"
)

func TestOwnerPinProvisionAndExplicitRotation(t *testing.T) {
	f := newCommandFixture(t, core.RoleLocal)
	f.init(t, commandTestPassword, ExitOK)
	get := func(password string, want int) keyruntime.OwnerRecipientPin {
		t.Helper()
		fd := passwordPipe(t, password)
		defer fd.Close()
		var out, log bytes.Buffer
		code := RunContext(context.Background(), []string{"owner-pin", "--config", f.configPath, "--password-fd", strconv.Itoa(int(fd.Fd()))}, &out, &log)
		if code != want {
			t.Fatal("pin command", code, log.String())
		}
		var p keyruntime.OwnerRecipientPin
		if want == ExitOK {
			if json.Unmarshal(out.Bytes(), &p) != nil {
				t.Fatal("invalid public pin")
			}
			v, e := base64.StdEncoding.DecodeString(p.RecipientPublicKey)
			if e != nil || len(v) != 32 {
				t.Fatal("bad X25519 public key")
			}
			h := pairing.OwnerRecipientID([32]byte(v))
			if p.RecipientID != hex.EncodeToString(h[:]) || p.DevicePublicKey == p.RecipientPublicKey {
				t.Fatal("inconsistent pin")
			}
		} else if out.Len() != 0 {
			t.Fatal("private operation disclosed output")
		}
		return p
	}
	a := get(commandTestPassword, ExitOK)
	get("wrong", ExitFailure)
	if get(commandTestPassword, ExitOK) != a {
		t.Fatal("key changed across restarts")
	}
	raw, e := os.ReadFile(f.configPath)
	if e != nil {
		t.Fatal(e)
	}
	var cfg map[string]any
	if json.Unmarshal(raw, &cfg) != nil {
		t.Fatal("fixture config")
	}
	cfg["owner_recipient_version"] = 2
	raw, _ = json.Marshal(cfg)
	if e = os.WriteFile(f.configPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	b := get(commandTestPassword, ExitOK)
	if b.RecipientVersion != 2 || b.RecipientID == a.RecipientID || b.DevicePublicKey != a.DevicePublicKey {
		t.Fatal("wrong rotation")
	}
}
