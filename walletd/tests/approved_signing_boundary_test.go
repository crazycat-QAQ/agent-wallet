package tests

import (
	"context"
	"reflect"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	signingports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
)

func TestSecp256k1AdapterExposesOnlyGatedSigningAndPublicVerification(t *testing.T) {
	typ := reflect.TypeFor[localhd.Secp256k1Signer]()
	allowed := map[string]bool{"SignApprovedPlan": true, "Verify": true, "RecoverPublic": true}
	if typ.NumMethod() != len(allowed) {
		t.Fatal("unexpected crypto adapter public method")
	}
	for i := range typ.NumMethod() {
		if !allowed[typ.Method(i).Name] {
			t.Fatal("crypto adapter exposes a private or arbitrary signing shortcut")
		}
	}
	verifier := reflect.TypeFor[signingports.SignatureVerifier]()
	if verifier.NumMethod() != 2 {
		t.Fatal("public verifier gained a signing operation")
	}
	for i := range verifier.NumMethod() {
		m := verifier.Method(i)
		if m.Name != "Verify" && m.Name != "RecoverPublic" {
			t.Fatal("public verification port can sign")
		}
		for j := 1; j < m.Type.NumIn(); j++ {
			if in := m.Type.In(j); in.Kind() != reflect.Array || in.Elem().Kind() != reflect.Uint8 {
				t.Fatal("public verification accepts a private handle or SDK object")
			}
		}
	}
}

func TestApprovedSigningInputIsNotCallerMintedGateProof(t *testing.T) {
	input := reflect.TypeFor[signingmodel.ApprovedSigningInput]()
	for _, name := range []string{"Approved", "Verified", "Committed", "SkipVerify", "ExposureReceiptHash", "SignatureGateCommit"} {
		if _, ok := input.FieldByName(name); ok {
			t.Fatal("caller input carries an authority/gate shortcut", name)
		}
	}
	source := reflect.TypeFor[signingports.ApprovalSource]()
	resolve, _ := source.MethodByName("Resolve")
	if resolve.Type.NumIn() != 2 || resolve.Type.In(0) != reflect.TypeFor[context.Context]() || resolve.Type.In(1) != reflect.TypeFor[signingmodel.SigningReference]() {
		t.Fatal("source can echo caller-supplied plan/digest as approval")
	}
	for _, port := range []reflect.Type{reflect.TypeFor[signingports.PlanSigner](), reflect.TypeFor[signingports.LocalHDSigningService]()} {
		if port.NumMethod() != 1 || port.Method(0).Name != "SignApprovedPlan" {
			t.Fatal("signing port exposes an arbitrary-hash shortcut")
		}
	}
	gate := reflect.TypeFor[signingports.SignatureGate]()
	for _, name := range []string{"Release", "Reset", "Retry", "DeleteExposure"} {
		if _, ok := gate.MethodByName(name); ok {
			t.Fatal("signing failure can release committed exposure")
		}
	}
}
func TestSigningFactsExcludeSecretsButRequestsAndExecutionsCannotBeStored(t *testing.T) {
	input := reflect.TypeFor[signingmodel.ApprovedSigningInput]()
	commit := reflect.TypeFor[signingmodel.SignatureGateCommit]()
	result := reflect.TypeFor[signingmodel.SignatureResult]()
	publicStorageBuffers[input] = map[string]bool{"PlanHash": true, "SigningDigest": true, "RequestProofHash": true, "AuthorizationReceiptHash": true}
	publicStorageBuffers[commit] = map[string]bool{"ExposureReceiptHash": true, "JournalHeadHash": true}
	publicStorageBuffers[result] = map[string]bool{"PublicKey": true, "Signature": true}
	defer func() {
		delete(publicStorageBuffers, input)
		delete(publicStorageBuffers, commit)
		delete(publicStorageBuffers, result)
	}()
	for _, typ := range []reflect.Type{input, commit, result} {
		if v := secretBoundaryViolations(typ); len(v) != 0 {
			t.Fatal("signing fact exposes secret or capability", v)
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[signingmodel.LocalHDSigningRequest](), reflect.TypeFor[signingmodel.Execution]()} {
		if len(secretBoundaryViolations(typ)) == 0 {
			t.Fatal("lease or execution may cross a storage boundary")
		}
	}
	execution := reflect.TypeFor[signingmodel.Execution]()
	for _, name := range []string{"Bytes", "PrivateKey", "Seed", "WDK", "SignHash"} {
		if _, ok := execution.MethodByName(name); ok {
			t.Fatal("execution exposes private material")
		}
	}
}
