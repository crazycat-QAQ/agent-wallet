package identity_test

import (
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"testing"
)

func TestInstanceInitParametersAndPasswordBoundary(t *testing.T) {
	p := identitymodel.InstanceInitParameters{InstanceID: "instance-1", NodeRole: domaincore.RoleLocal, Environment: "test"}
	hash, err := p.BindingHash()
	if err != nil || hash == [32]byte{} {
		t.Fatal("valid public parameters")
	}
	for _, mutate := range []func(*identitymodel.InstanceInitParameters){func(p *identitymodel.InstanceInitParameters) { p.InstanceID = "instance-2" }, func(p *identitymodel.InstanceInitParameters) { p.NodeRole = domaincore.RolePolicy }, func(p *identitymodel.InstanceInitParameters) { p.Environment = "prod" }} {
		next := p
		mutate(&next)
		h, err := next.BindingHash()
		if err != nil || h == hash {
			t.Fatal("binding collision")
		}
	}
	for _, bad := range []identitymodel.InstanceInitParameters{{}, {InstanceID: "instance-1", NodeRole: domaincore.RoleLocal, Environment: "../test"}, {InstanceID: "instance-1", NodeRole: "unknown", Environment: "test"}} {
		if bad.Validate() == nil {
			t.Fatal("invalid init parameters")
		}
	}
	password, _ := secretmodel.NewSecretBytes([]byte("CANARY-password"))
	defer password.Destroy()
	r := identitymodel.InstanceInitRequest{InstanceInitParameters: p, OperationID: "init-1", Password: password}
	if r.Validate() != nil {
		t.Fatal("valid request rejected")
	}
	if _, err = json.Marshal(r); err == nil {
		t.Fatal("password request encoded")
	}
	r.OperationID = "init-2"
	h, _ := r.BindingHash()
	if h != hash {
		t.Fatal("proposed operation ID changed public intent hash")
	}
	password.Destroy()
	if r.Validate() == nil {
		t.Fatal("destroyed credential accepted")
	}
}
