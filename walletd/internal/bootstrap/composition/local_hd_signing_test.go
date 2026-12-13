package composition

import (
	"context"
	"strings"
	"testing"

	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func TestFixedSigningCompositionCannotEnableSignature(t *testing.T) {
	cfg, e := startupconfig.DecodeConfig(strings.NewReader(validConfig))
	if e != nil {
		t.Fatal(e)
	}
	runtime, e := NewKeyRuntime(unusedKeyStore{}, "instance-1", cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer runtime.Close(context.Background())
	service, e := newLocalHDSigning(runtime)
	if e != nil {
		t.Fatal(e)
	}
	path, e := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/0")
	if e != nil {
		t.Fatal(e)
	}
	ref := domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet"}
	input := signingmodel.ApprovedSigningInput{Root: walletmodel.RootKeyBinding{Ref: ref, KeyRef: "key"}, BackendID: walletmodel.LocalHDBackendID, RequestID: "request", PlanHash: [32]byte{1}, SigningDigest: [32]byte{2}, DerivationPath: path, ChainID: "1", AuthorizationKind: signingmodel.AuthorizationAgent, RequestProofHash: [32]byte{3}, AuthorizationReceiptHash: [32]byte{4}, ReservationID: "reservation"}
	q := signingmodel.LocalHDSigningRequest{Input: input, Lease: secretmodel.WalletUnlockLease{Ref: ref, Token: [32]byte{7}}, SigningAttemptID: "attempt"}
	if q.Validate() != nil {
		t.Fatal("test request is malformed")
	}
	result, e := service.SignApprovedPlan(context.Background(), q)
	if e != domaincore.ErrSigningUnavailable || result != (signingmodel.SignatureResult{}) {
		t.Fatal("production accepted shape-only approval", e)
	}
	if _, e = newLocalHDSigning(nil); e != domaincore.ErrInvalidArgument {
		t.Fatal("nil signing runtime accepted")
	}
}
