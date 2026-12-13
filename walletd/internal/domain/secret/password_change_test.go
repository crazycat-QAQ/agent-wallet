package secret_test

import (
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"testing"
	"time"
)

func TestPasswordChangeRecordAndCredentialBoundaries(t *testing.T) {
	old, _ := secretmodel.NewSecretBytes([]byte("old"))
	defer old.Destroy()
	next, _ := secretmodel.NewSecretBytes([]byte("new"))
	defer next.Destroy()
	req := secretmodel.PasswordChangeRequest{OperationID: "op", OldPassword: old, NewPassword: next}
	if req.Validate() != nil {
		t.Fatal("valid request")
	}
	if _, err := json.Marshal(req); err == nil {
		t.Fatal("credentials serialized")
	}
	req.OldPassword = secretmodel.SecretBytes{}
	if req.Validate() == nil {
		t.Fatal("missing old password accepted")
	}
	r := secretmodel.PasswordChangeRecord{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: "instance"}, OperationID: "op", PreviousVersion: 1, CredentialVersion: 2, DataKeyVersion: 1, WrapperHash: [32]byte{1}, CreatedAt: time.Now().UTC()}
	if r.Validate() != nil {
		t.Fatal("valid receipt")
	}
	for _, mutate := range []func(*secretmodel.PasswordChangeRecord){func(r *secretmodel.PasswordChangeRecord) { r.WrapperHash = [32]byte{} }, func(r *secretmodel.PasswordChangeRecord) {
		r.PreviousVersion = domaincore.StateVersion(domaincore.MaxVersion)
		r.CredentialVersion = r.PreviousVersion + 1
	}, func(r *secretmodel.PasswordChangeRecord) { r.CredentialVersion = 1 }, func(r *secretmodel.PasswordChangeRecord) { r.DataKeyVersion = 0 }, func(r *secretmodel.PasswordChangeRecord) { r.Scope.WalletID = "unexpected" }} {
		copy := r
		mutate(&copy)
		if copy.Validate() == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
}
