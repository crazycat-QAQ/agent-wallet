package signing

import (
	"strings"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func signingInput(t *testing.T) ApprovedSigningInput {
	t.Helper()
	path, e := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/0")
	if e != nil {
		t.Fatal(e)
	}
	return ApprovedSigningInput{Root: walletmodel.RootKeyBinding{Ref: domaincore.WalletRef{InstanceID: "instance", WalletID: "wallet"}, KeyRef: "key"}, BackendID: walletmodel.LocalHDBackendID, RequestID: "request", PlanHash: [32]byte{1}, SigningDigest: [32]byte{2}, DerivationPath: path, ChainID: "1", AuthorizationKind: AuthorizationAgent, RequestProofHash: [32]byte{3}, AuthorizationReceiptHash: [32]byte{4}, ReservationID: "reservation"}
}
func TestApprovedInputShapeIsNotAuthority(t *testing.T) {
	input := signingInput(t)
	if input.ValidateLocalHD() != nil {
		t.Fatal("valid input rejected")
	}
	for _, kind := range []AuthorizationKind{AuthorizationAgent, AuthorizationOwnerRecovery} {
		v := input
		v.AuthorizationKind = kind
		if v.ValidateLocalHD() != nil {
			t.Fatal("supported proof kind rejected")
		}
	}
	zeroDigest := input
	zeroDigest.SigningDigest = [32]byte{}
	if zeroDigest.ValidateLocalHD() != nil {
		t.Fatal("message digest treated as a private scalar")
	}
	for _, change := range []func(*ApprovedSigningInput){
		func(v *ApprovedSigningInput) { v.PlanHash = [32]byte{} }, func(v *ApprovedSigningInput) { v.RequestProofHash = [32]byte{} }, func(v *ApprovedSigningInput) { v.AuthorizationReceiptHash = [32]byte{} }, func(v *ApprovedSigningInput) { v.ReservationID = "" }, func(v *ApprovedSigningInput) { v.RequestID = "" }, func(v *ApprovedSigningInput) { v.ActiveConfigID = "MPC-config" }, func(v *ApprovedSigningInput) { v.AuthorizationKind = "owner" }, func(v *ApprovedSigningInput) { v.DerivationPath, _ = walletmodel.ParseDerivationPath("m") }, func(v *ApprovedSigningInput) { v.BackendID = "unknown" },
	} {
		v := input
		change(&v)
		if v.ValidateLocalHD() == nil {
			t.Fatal("incomplete input accepted")
		}
	}
	req := LocalHDSigningRequest{Input: input, Lease: secretmodel.WalletUnlockLease{Ref: input.Root.Ref, Token: [32]byte{1}}, SigningAttemptID: "attempt"}
	if req.Validate() != nil {
		t.Fatal("valid request rejected")
	}
	req.Lease.Ref.WalletID = "another"
	if req.Validate() != domaincore.ErrScopeMismatch {
		t.Fatal("lease scope mismatch accepted")
	}
}
func TestSigningChainIDHasOneBoundedEVMInterpretation(t *testing.T) {
	maximum := strings.Repeat("9", MaxChainIDBytes)
	for _, id := range []string{"0", "1", "137", maximum} {
		if !validEVMChainID(id) {
			t.Fatal("canonical chain ID string rejected")
		}
	}
	overflow := strings.Repeat("9", MaxChainIDBytes+1)
	for _, id := range []string{"", "00", "01", "0x1", " 1", "1 ", "+1", "-1", "1.0", "1e2", "١", overflow} {
		if validEVMChainID(id) {
			t.Fatal("ambiguous/overflow chain ID accepted")
		}
	}
}
func TestSigningResultCannotSubstituteInput(t *testing.T) {
	input := signingInput(t)
	r := SignatureResult{Input: input, Algorithm: AlgorithmECDSASecp256k1, PublicKey: [33]byte{2}, Signature: [65]byte{1}}
	if r.ValidateFor(input) != nil {
		t.Fatal("public result shape rejected")
	}
	r.Input.PlanHash[0] ^= 1
	if r.ValidateFor(input) == nil {
		t.Fatal("another plan result accepted")
	}
}
