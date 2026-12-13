GO ?= go
TEST_PACKAGES ?= ./...
TEST_FLAGS ?=
COMMIT ?= $(shell git rev-parse --verify HEAD 2>/dev/null || printf unknown)
DIRTY ?= $(shell if test -n "$$(git status --porcelain --untracked-files=normal 2>/dev/null)"; then printf true; else printf false; fi)
BUILD_TIME ?= unknown
FUZZ_TIME ?= 5s
GOVULNCHECK_VERSION := v1.8.0
META = github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/buildinfo
LDFLAGS = -X $(META).commit=$(COMMIT) -X $(META).dirty=$(DIRTY) -X $(META).buildTime=$(BUILD_TIME) $(if $(VERSION),-X $(META).version=$(VERSION))

.PHONY: build test vet race fmt fmt-check check fuzz cross-build inventory security-scan vectors-check hd-vectors-check evm-reference-check

build:
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/walletd ./cmd/walletd

test:
	$(GO) test $(TEST_FLAGS) $(TEST_PACKAGES)

vet:
	$(GO) vet ./...

race:
	CGO_ENABLED=1 $(GO) test -race $(TEST_FLAGS) $(TEST_PACKAGES)

fmt:
	gofmt -w cmd internal tests

fmt-check:
	@files=$$(gofmt -l cmd internal tests) && if test -n "$$files"; then printf '%s\n' "$$files"; exit 1; fi

check: fmt-check vet test race

# Shared repo-level inputs/answers; all verification is read-only.
vectors-check: hd-vectors-check
	python3 -B internal/adapters/mpc/tauruscmp/testdata/verify_fingerprint.py
	python3 -B ../protocol/testdata/owner-task-v1/reference_verify.py
	python3 -B ../protocol/testdata/mpc-session-v1/reference_verify.py
	python3 -B ../protocol/testdata/mpc-envelope-v1/reference_verify.py
	python3 -B ../protocol/testdata/peer-control-v1/reference_verify.py
	python3 -B ../protocol/testdata/pairing-control-v1/reference_verify.py
	python3 -B ../protocol/testdata/pairing-v1/reference_verify.py
	python3 -B ../protocol/testdata/reconcile-request-v1/reference_verify.py
	python3 -B ../protocol/testdata/transaction-query-v1/reference_verify.py
	python3 -B ../protocol/testdata/signed-payload-read-v1/reference_verify.py
	python3 -B ../protocol/testdata/address-derive-v1/reference_verify.py
	python3 -B ../protocol/testdata/local-management-v1/reference_verify.py
	python3 -B ../protocol/testdata/nonce-finality-v1/reference_verify.py
	python3 -B ../protocol/testdata/replacement-v1/reference_verify.py
	python3 -B ../protocol/testdata/broadcast-report-v1/reference_verify.py
	python3 -B ../protocol/testdata/exposure-v1/reference_verify.py
	python3 -B ../protocol/testdata/authorization-v1/reference_verify.py
	python3 -B ../protocol/testdata/critical-journal-v1/reference_verify.py
	python3 -B ../protocol/testdata/audit-v1/reference_verify.py
	python3 -B ../protocol/testdata/transaction-confirmation-v1/reference_verify.py
	python3 -B ../protocol/testdata/transaction-abort-v1/reference_verify.py
	python3 -B internal/adapters/canonicalcbor/testdata/evm-intent-v1/reference_verify.py
	python3 -B ../protocol/testdata/policy-manifest-v1/reference_verify.py
	python3 -B ../protocol/testdata/policy-manifest-v1/binding_reference_verify.py
	python3 -B ../protocol/testdata/policy-manifest-v1/activation_reference_verify.py
	python3 -B internal/adapters/chain/evm/testdata/interop-v1/reference_verify.py
	python3 -B internal/adapters/chain/evm/testdata/eip1559-payload-v1/reference_verify.py
	python3 -B internal/adapters/chain/evm/testdata/eip1559-assembly-v1/reference_verify.py
	python3 -B internal/adapters/chain/evm/testdata/eip1559-signature-v1/reference_verify.py
	python3 -B internal/adapters/chain/evm/testdata/eip1559-unsigned-v1/reference_verify.py
	python3 -B internal/adapters/chain/evm/testdata/contract-call-v1/reference_verify.py
	python3 -B internal/adapters/canonicalcbor/testdata/evm-plan-v1/reference_verify.py
	python3 -B internal/adapters/chain/evm/testdata/public-key-address-v1/reference_verify.py
	python3 -B internal/adapters/localhd/testdata/secp256k1/reference_verify.py
	python3 -B internal/adapters/localhd/testdata/recovery/reference_verify.py
	$(GO) test ./internal/adapters/canonicalcbor ./internal/adapters/identity ./internal/adapters/chain/evm ./internal/application/... ./tests -run 'Shared|Golden|Vectors|MatchIndependent|RFC8032|Interop|EVMSignatureFrom'
	python3 -B ../protocol/testdata/v1/reference/verify.py

# Optional live independent tool; default vectors-check remains offline/Go+Python.
# Install the locked test-only package in a temporary directory, then pass it here.
evm-reference-check:
	@test -n "$(EVM_REFERENCE_RUNTIME)" || { printf '%s\n' 'Set EVM_REFERENCE_RUNTIME to the locked temporary reference runtime'; exit 1; }
	node internal/adapters/chain/evm/testdata/interop-v1/reference_verify.mjs "$(EVM_REFERENCE_RUNTIME)"
	node internal/adapters/chain/evm/testdata/w1-base-vector/verify.mjs "$(EVM_REFERENCE_RUNTIME)"

# Public HD reference corpus; read-only and offline, including independent checks.
hd-vectors-check:
	$(GO) test ./tests/hdvectors ./internal/adapters/bip39mnemonic ./internal/adapters/localhd -run 'Official|Immutable|IndependentSecp256k1|IndependentRecovery'
	python3 -B tests/hdvectors/reference/verify.py

fuzz:
	$(GO) test ./internal/adapters/mpc/tauruscmp -run '^$$' -fuzz '^FuzzCMPInboundProof$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzMPCEnvelopeCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzPeeringCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzPairingControlCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzPairingCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzReconcileRequestCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzTransactionQueryCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzPayloadReadCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzManagementCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/api/local -run '^$$' -fuzz '^FuzzStrictLocalJSON$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/application/signing -run '^$$' -fuzz '^FuzzExecutionDeadlineAcrossGateRead$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzNonceFinalityCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzReplacementCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzBroadcastCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzQuotaGateCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzAuthorizationCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/quota -run '^$$' -fuzz '^FuzzQuotaExactArithmetic$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzCriticalCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzAuditCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/evm -run '^$$' -fuzz '^FuzzPolicySingleTransactionAmount$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzEVMConfirmationCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzEVMAbortCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/evm -run '^$$' -fuzz '^FuzzNonceSlotSelection$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzEVMIntentCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/evm -run '^$$' -fuzz '^FuzzEVMNonceAllocation$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/transaction -run '^$$' -fuzz '^FuzzTransactionJobTransitions$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/storage/sqlite -run '^$$' -fuzz '^FuzzPolicyActivationStoredEvidence$$' -fuzztime=$(FUZZ_TIME) -fuzzminimizetime=1x
	$(GO) test ./internal/domain/policy -run '^$$' -fuzz '^FuzzAgentBindingVersions$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzPolicyManifestCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/identity -run '^$$' -fuzz '^FuzzPolicyManifestSignatureBinding$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/evm -run '^$$' -fuzz '^FuzzEVMRPCSettings$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMRPCHeaderDecode$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMInteropExternalWireAgreement$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMInteropIntentPlanCommitment$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMSignedPayloadHashAgreement$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMSignedPayloadFullPlanBinding$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMAssembledWireAgreement$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMAssemblyFullPlanBinding$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMSignatureRecoveryAgreement$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMSignatureFullPlanBinding$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEIP1559UnsignedPlanAgreement$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEIP1559DigestFieldSensitivity$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzERC20TransferABIStrict$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzERC20TransferPlanAgreement$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzTrustedContractCallPlanAgreement$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzContractCallSemanticDecode$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzNativeTransferPlanAgreement$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzNativeTransferSemanticDecode$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/address -run '^$$' -fuzz '^FuzzAddressAllocationScope$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/bootstrap/config -run '^$$' -fuzz '^FuzzDecodeConfig$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/bootstrap/command -run '^$$' -fuzz '^FuzzDecodeInitDocument$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/secret -run '^$$' -fuzz '^FuzzSecretAADFraming$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/secret -run '^$$' -fuzz '^FuzzArgonParameterDecoder$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/wallet -run '^$$' -fuzz '^FuzzDerivationPath$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/evm -run '^$$' -fuzz '^FuzzEVMScalarEncoding$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/evm -run '^$$' -fuzz '^FuzzEVMIntentBoundaries$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/application/chain -run '^$$' -fuzz '^FuzzChainProfileSelection$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMAddressInput$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/chain/evm -run '^$$' -fuzz '^FuzzEVMPublicKeyAddress$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/localhd -run '^$$' -fuzz '^FuzzBIP32ScopedDerivation$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/localhd -run '^$$' -fuzz '^FuzzSecp256k1PublicSignature$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/localhd -run '^$$' -fuzz '^FuzzRecoveryPackageAuthentication$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/application/signing -run '^$$' -fuzz '^FuzzApprovedSigningBindingMismatch$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/bip39mnemonic -run '^$$' -fuzz '^FuzzGeneratedMnemonicMaterial$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/bip39mnemonic -run '^$$' -fuzz '^FuzzMnemonicDecode$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/bip39mnemonic -run '^$$' -fuzz '^FuzzMnemonicCodecRoundTrip$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/envelopecipher -run '^$$' -fuzz '^FuzzCiphertextMutationNeverReleasesPlaintext$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzCanonicalProfile$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzSignedMessageSchemas$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzCanonicalCodec$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzEVMPlanCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzEVMPlanFieldCommitment$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzSharedCanonicalReference$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/identity -run '^$$' -fuzz '^FuzzIdentityPublicKeys$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/identity -run '^$$' -fuzz '^FuzzIdentitySignatures$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzAddressDerivationCanonical$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/canonicalcbor -run '^$$' -fuzz '^FuzzQuotaStateTransitions$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/adapters/storage/sqlite -run '^$$' -fuzz '^FuzzMigrationSQLGuard$$' -fuzztime=$(FUZZ_TIME)
	$(GO) test ./internal/domain/storage -run '^$$' -fuzz '^FuzzStorageValidationDoesNotEchoInput$$' -fuzztime=$(FUZZ_TIME)
	@if [ "$$($(GO) env GOOS)" = darwin ]; then \
		$(GO) test ./internal/adapters/storage/localfs -run '^$$' -fuzz '^FuzzDarwinACLBuffer$$' -fuzztime=$(FUZZ_TIME); \
	fi

cross-build:
	@mkdir -p dist
	@set -e; for os in linux darwin; do for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -buildvcs=false ./internal/...; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/walletd-$$os-$$arch ./cmd/walletd; \
	done; done

inventory:
	$(GO) list -m all

security-scan:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Optional full local EVM execution harness, locked separately from production.
.PHONY: evm-integration
evm-integration:
	$(GO) test -modfile=tests/evmintegration/evm.mod -mod=readonly -tags=evmintegration ./internal/bootstrap/composition -run '^TestChapter8ActualEVMExecution$$' -count=1
