package composition

import (
	"strings"
	"testing"

	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

func TestPasswordOnlyProtectorRegistry(t *testing.T) {
	r := newKeyProtectorRegistry()
	p, err := r.Get("password")
	if err != nil || p.ProtectorID() != secretmodel.ProtectorPassword {
		t.Fatal("password protector unavailable")
	}
	for _, id := range []string{"", "kms", "vault", "os-keychain"} {
		p, err := r.Get(id)
		if err != domaincore.ErrUnsupportedEnvelope || p != nil {
			t.Fatal("unimplemented protector advertised")
		}
	}
	for _, field := range []string{"password", "kdf_memory", "unlock_mode", "kms_token"} {
		_, err := startupconfig.DecodeConfig(strings.NewReader(`{"node_role":"local","data_directory":"/private/walletd","` + field + `":"CANARY"}`))
		if err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Fatal("startup accepted credentials or override")
		}
	}
}
