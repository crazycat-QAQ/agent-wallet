package localhd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

type signatureVector struct {
	ID           string `json:"id"`
	SeedHex      string `json:"seed_hex"`
	Path         string `json:"path"`
	DigestHex    string `json:"digest_hex"`
	PublicKeyHex string `json:"public_key_hex"`
	SignatureHex string `json:"signature_hex"`
}

func signatureVectors(t testing.TB) []signatureVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/secp256k1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != "ab8b2c7a8870fdd6b80c3196f9e1ca5f33e883e974d793325e09afc8d845cd7a" {
		t.Fatal("fixed independent secp256k1 answers changed")
	}
	var suite struct {
		Version int               `json:"version"`
		Vectors []signatureVector `json:"vectors"`
	}
	if json.Unmarshal(raw, &suite) != nil || suite.Version != 1 || len(suite.Vectors) != 8 {
		t.Fatal("invalid independent signature suite")
	}
	return suite.Vectors
}

// All proof/gate data here is a TEST fixture, not a real authorization service.
type cryptoExecution struct {
	signingmodel.Execution
	ctx    context.Context
	input  signingmodel.ApprovedSigningInput
	commit signingmodel.SignatureGateCommit
	checks int
	hook   func(int) error
}

func (e *cryptoExecution) Context() context.Context                     { return e.ctx }
func (e *cryptoExecution) Input() signingmodel.ApprovedSigningInput     { return e.input }
func (e *cryptoExecution) GateCommit() signingmodel.SignatureGateCommit { return e.commit }
func (e *cryptoExecution) Check(c context.Context) error {
	e.checks++
	if e.hook != nil {
		if err := e.hook(e.checks); err != nil {
			return err
		}
	}
	if err := e.ctx.Err(); err != nil {
		return err
	}
	return c.Err()
}

func cryptoApproval(t testing.TB, root walletmodel.RootKeyHandle, path string, digest [32]byte) *cryptoExecution {
	t.Helper()
	at := time.Now().UTC().Add(-time.Minute)
	input := signingmodel.ApprovedSigningInput{Root: root.RootBinding(), BackendID: walletmodel.LocalHDBackendID, RequestID: "crypto-request", PlanHash: [32]byte{1}, SigningDigest: digest, DerivationPath: hdPath(t, path), ChainID: "1", AuthorizationKind: signingmodel.AuthorizationAgent, RequestProofHash: [32]byte{2}, AuthorizationReceiptHash: [32]byte{3}, ReservationID: "crypto-reservation"}
	identity, err := publicIdentity(root.(*rootKeyHandle).key)
	if err != nil {
		t.Fatal(err)
	}
	state := signingmodel.ApprovedSigningState{
		Input:         input,
		Instance:      storagemodel.InstanceMetadata{ID: input.Root.Ref.InstanceID, NodeRole: domaincore.RoleLocal, Environment: "test", State: domaincore.InstanceInitialized, OwnerPublicKeyVersion: 1, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}},
		Wallet:        storagemodel.WalletMetadata{Ref: input.Root.Ref, Mode: domaincore.WalletLocalHD, State: domaincore.WalletActive, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}},
		Root:          walletmodel.LocalHDRootRecord{Creation: walletmodel.LocalHDCreation{Binding: input.Root, CreationID: "crypto-creation", Kind: walletmodel.LocalHDImport, CreatedAt: at}, BackendID: walletmodel.LocalHDBackendID, Root: identity, Encoding: walletmodel.MnemonicFormat{Wordlist: walletmodel.BIP39EnglishWordlist, Version: walletmodel.BIP39EncodingV1}, DataKeyVersion: 1},
		PolicyVersion: 1, AuthorizationVersion: 1, ReservationVersion: 1, ExpiresAt: time.Now().UTC().Add(time.Minute),
	}
	commit := signingmodel.SignatureGateCommit{Approved: state, SigningAttemptID: "crypto-attempt", ExposureReceiptHash: [32]byte{4}, JournalHeadHash: [32]byte{5}, Version: 1, CommittedAt: time.Now().UTC()}
	if err := commit.ValidateFor(state, commit.SigningAttemptID, time.Now()); err != nil {
		t.Fatal(err)
	}
	return &cryptoExecution{ctx: context.Background(), input: input, commit: commit}
}

func TestIndependentSecp256k1SigningVectors(t *testing.T) {
	signer := Secp256k1Signer{}
	for _, v := range signatureVectors(t) {
		t.Run(v.ID, func(t *testing.T) {
			root := hdOpen(t, context.Background(), decodePublicHex(t, v.SeedHex), hdTestGuard{ctx: context.Background()})
			var digest [32]byte
			copy(digest[:], decodePublicHex(t, v.DigestHex))
			e := cryptoApproval(t, root, v.Path, digest)
			result, err := signer.SignApprovedPlan(context.Background(), root, e)
			if err != nil || result.ValidateFor(e.input) != nil || !bytes.Equal(result.Signature[:], decodePublicHex(t, v.SignatureHex)) || !bytes.Equal(result.PublicKey[:], decodePublicHex(t, v.PublicKeyHex)) {
				t.Fatal("signature differs from independent RFC6979/BIP-32 answer", err)
			}
			// Generic Go ECDSA is an additional verification path; it does not
			// enforce our recovery-ID/low-S profile on its own.
			pub, err := ethcrypto.DecompressPubkey(result.PublicKey[:])
			if err != nil || !genericECDSAVerify(pub, digest, result.Signature) {
				t.Fatal("independent ECDSA verification failed")
			}
			if err = signer.Verify(context.Background(), digest, result.PublicKey, result.Signature); err != nil {
				t.Fatal(err)
			}
			public, err := signer.RecoverPublic(context.Background(), digest, result.Signature)
			if err != nil || public != result.PublicKey {
				t.Fatal("recovery differs", err)
			}
			second, err := signer.SignApprovedPlan(context.Background(), root, e)
			if err != nil || second != result {
				t.Fatal("deterministic algorithm differs; gate replay prevention belongs to the use case", err)
			}
			root.(*rootKeyHandle).mu.Lock()
			busy := root.(*rootKeyHandle).busy
			root.(*rootKeyHandle).mu.Unlock()
			if busy || e.checks < 5 {
				t.Fatal("private operation or execution checks missing")
			}
		})
	}
}

// Geth's CGO elliptic.Curve adapter represents infinity as nil coordinates,
// whereas Go's legacy ECDSA expects (0,0). This TEST-only wrapper translates that
// representation; all point arithmetic remains in the original curve. Production
// uses Geth's dedicated VerifySignature and does not need this compatibility shim.
func genericECDSAVerify(public *ecdsa.PublicKey, digest [32]byte, signature [65]byte) bool {
	public.Curve = genericECDSACurve{public.Curve}
	return ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:64]))
}

type genericECDSACurve struct{ elliptic.Curve }

func finiteCoordinates(x, y *big.Int) (*big.Int, *big.Int) {
	if x == nil || y == nil {
		return new(big.Int), new(big.Int)
	}
	return x, y
}
func (c genericECDSACurve) ScalarBaseMult(k []byte) (*big.Int, *big.Int) {
	return finiteCoordinates(c.Curve.ScalarBaseMult(k))
}
func (c genericECDSACurve) ScalarMult(x, y *big.Int, k []byte) (*big.Int, *big.Int) {
	return finiteCoordinates(c.Curve.ScalarMult(x, y, k))
}
func (c genericECDSACurve) Add(x, y, u, v *big.Int) (*big.Int, *big.Int) {
	return finiteCoordinates(c.Curve.Add(x, y, u, v))
}

func publicSignature(t testing.TB) (digest [32]byte, public [33]byte, sig [65]byte) {
	t.Helper()
	v := signatureVectors(t)[0]
	copy(digest[:], decodePublicHex(t, v.DigestHex))
	copy(public[:], decodePublicHex(t, v.PublicKeyHex))
	copy(sig[:], decodePublicHex(t, v.SignatureHex))
	return
}

func TestSecp256k1RejectsMalleabilityAndRecoveryIDMismatch(t *testing.T) {
	digest, public, sig := publicSignature(t)
	signer := Secp256k1Signer{}
	high := sig
	s := new(big.Int).SetBytes(sig[32:64])
	new(big.Int).Sub(ethcrypto.S256().Params().N, s).FillBytes(high[32:64])
	high[64] ^= 1
	pub, err := ethcrypto.DecompressPubkey(public[:])
	if err != nil || !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(high[:32]), new(big.Int).SetBytes(high[32:64])) {
		t.Fatal("test did not construct mathematically valid high-S twin")
	}
	if signer.Verify(context.Background(), digest, public, high) != domaincore.ErrSignatureInvalid {
		t.Fatal("high-S twin verified")
	}
	if got, err := signer.RecoverPublic(context.Background(), digest, high); err != domaincore.ErrSignatureInvalid || got != [33]byte{} {
		t.Fatal("high-S twin recovered")
	}
	wrongID := sig
	wrongID[64] ^= 1
	if !ethcrypto.VerifySignature(public[:], digest[:], wrongID[:64]) || signer.Verify(context.Background(), digest, public, wrongID) != domaincore.ErrSignatureInvalid {
		t.Fatal("verification ignored recovery-ID/public-key agreement")
	}
}

func TestSecp256k1RejectsInvalidScalarsPointsAndContexts(t *testing.T) {
	digest, public, original := publicSignature(t)
	signer := Secp256k1Signer{}
	n := ethcrypto.S256().Params().N
	for _, offset := range []int{0, 32} {
		for _, scalar := range []*big.Int{big.NewInt(0), new(big.Int).Set(n), new(big.Int).Add(n, big.NewInt(1))} {
			sig := original
			scalar.FillBytes(sig[offset : offset+32])
			if signer.Verify(context.Background(), digest, public, sig) != domaincore.ErrSignatureInvalid {
				t.Fatal("out-of-range scalar accepted")
			}
			if p, e := signer.RecoverPublic(context.Background(), digest, sig); p != [33]byte{} || e != domaincore.ErrSignatureInvalid {
				t.Fatal("out-of-range scalar recovered")
			}
		}
	}
	for _, id := range []byte{2, 3, 27, 28, 35, 255} {
		sig := original
		sig[64] = id
		if signer.Verify(context.Background(), digest, public, sig) != domaincore.ErrSignatureInvalid {
			t.Fatal("non-profile recovery ID accepted")
		}
	}
	for _, bad := range [][33]byte{{}, {4, 1}, {2}, {3}} {
		if signer.Verify(context.Background(), digest, bad, original) != domaincore.ErrSignatureInvalid {
			t.Fatal("invalid compressed point accepted")
		}
	}
	changed := digest
	changed[0] ^= 1
	if signer.Verify(context.Background(), changed, public, original) != domaincore.ErrSignatureInvalid {
		t.Fatal("signature valid for different digest")
	}
	if signer.Verify(nil, digest, public, original) != domaincore.ErrInvalidArgument {
		t.Fatal("nil verification context accepted")
	}
	if p, e := signer.RecoverPublic(nil, digest, original); p != [33]byte{} || e != domaincore.ErrInvalidArgument {
		t.Fatal("nil recovery context accepted")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if signer.Verify(canceled, digest, public, original) != context.Canceled {
		t.Fatal("canceled verification accepted")
	}
	if p, e := signer.RecoverPublic(canceled, digest, original); p != [33]byte{} || e != context.Canceled {
		t.Fatal("canceled recovery released a public key")
	}
}

func TestSecp256k1GatedSigningDropsLateResultsAndSanitizesErrors(t *testing.T) {
	for _, mode := range []string{"deny-before-derive", "deny-before-conversion", "deny-before-sign", "deny-after-sign", "deny-after-cleanup", "root-revoke", "execution-cancel", "caller-cancel", "changed-input", "changed-gate", "panic", "private-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root := hdOpen(t, ctx, bytes.Repeat([]byte{0x71}, 64), hdTestGuard{ctx: ctx})
			e := cryptoApproval(t, root, "m/44'/60'/0'/0/0", [32]byte{1})
			executionContext, cancelExecution := context.WithCancel(context.Background())
			defer cancelExecution()
			e.ctx = executionContext
			failAt := map[string]int{"deny-before-derive": 1, "deny-before-conversion": 2, "deny-before-sign": 3, "deny-after-sign": 4, "deny-after-cleanup": 5}[mode]
			e.hook = func(at int) error {
				if at == failAt {
					return domaincore.ErrAuthorizationDenied
				}
				if at != 4 {
					return nil
				}
				switch mode {
				case "root-revoke":
					root.Destroy()
				case "execution-cancel":
					cancelExecution()
				case "caller-cancel":
					cancel()
				case "changed-input":
					e.input.SigningDigest[0] ^= 1
				case "changed-gate":
					e.commit.ExposureReceiptHash[0] ^= 1
				case "panic":
					panic("PRIVATE-KEY-CANARY")
				case "private-error":
					return errors.New("PRIVATE-KEY-CANARY")
				}
				return nil
			}
			result, err := (Secp256k1Signer{}).SignApprovedPlan(ctx, root, e)
			if err == nil || result != (signingmodel.SignatureResult{}) || bytes.Contains([]byte(err.Error()), []byte("CANARY")) {
				t.Fatal("late/private result escaped", err)
			}
			root.Destroy()
			hdAssertCleared(t, root.Cleared())
		})
	}
}

func TestSecp256k1RejectsUnboundExpiredAndForeignExecutions(t *testing.T) {
	for _, mode := range []string{"nil-context", "nil-execution", "nil-root", "foreign-root", "typed-nil-root", "binding", "root-public", "root-chain-code", "input-gate", "missing-journal", "future-gate", "expired", "root-path", "mpc-backend", "destroyed-root"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root := hdOpen(t, ctx, bytes.Repeat([]byte{0x73}, 64), hdTestGuard{ctx: ctx})
			e := cryptoApproval(t, root, "m/0'/1", [32]byte{2})
			var execution signingmodel.Execution = e
			switch mode {
			case "nil-context":
				ctx = nil
			case "nil-execution":
				execution = nil
			case "nil-root":
				root = nil
			case "typed-nil-root":
				root = (*rootKeyHandle)(nil)
			case "foreign-root":
				root = &foreignSigningRoot{RootKeyHandle: root}
			case "binding":
				e.input.Root.KeyRef = "other-key"
			case "root-public":
				e.commit.Approved.Root.Root.PublicKey[1] ^= 1
			case "root-chain-code":
				e.commit.Approved.Root.Root.ChainCode[0] ^= 1
			case "input-gate":
				e.input.SigningDigest[0] ^= 1
			case "missing-journal":
				e.commit.JournalHeadHash = [32]byte{}
			case "future-gate":
				e.commit.CommittedAt = time.Now().Add(time.Hour)
			case "expired":
				e.commit.Approved.ExpiresAt = time.Now().Add(-time.Second)
			case "root-path":
				e.input.DerivationPath = hdPath(t, "m")
				e.commit.Approved.Input = e.input
			case "mpc-backend":
				e.input.BackendID = "mpc"
				e.commit.Approved.Input = e.input
			case "destroyed-root":
				root.Destroy()
			}
			if result, err := (Secp256k1Signer{}).SignApprovedPlan(ctx, root, execution); err == nil || result != (signingmodel.SignatureResult{}) {
				t.Fatal("invalid execution released signature")
			}
		})
	}
}

type foreignSigningRoot struct{ walletmodel.RootKeyHandle }

func TestSigningKeyOwnedScalarClearsOnEveryExit(t *testing.T) {
	for _, mode := range []string{"success", "error", "panic"} {
		t.Run(mode, func(t *testing.T) {
			root := publicRoot(t)
			var retained *ecdsa.PrivateKey
			var limbs []big.Word
			panicked := false
			func() {
				defer func() { panicked = recover() != nil }()
				err := withSigningKey(root, func(key *ecdsa.PrivateKey, public [33]byte) error {
					retained, limbs = key, key.D.Bits()
					if public[0] != 2 && public[0] != 3 {
						t.Fatal("missing public identity")
					}
					if mode == "panic" {
						panic("test-private-canary")
					}
					if mode == "error" {
						return domaincore.ErrAuthorizationDenied
					}
					return nil
				})
				if (mode == "error") != (err != nil) {
					t.Fatal("callback outcome changed")
				}
			}()
			if retained == nil || retained.D.Sign() != 0 || len(limbs) == 0 || panicked != (mode == "panic") {
				t.Fatal("owned scalar lifetime incorrect")
			}
			for _, limb := range limbs {
				if limb != 0 {
					t.Fatal("private big.Int backing words retained")
				}
			}
		})
	}
}

func FuzzSecp256k1PublicSignature(f *testing.F) {
	for _, v := range signatureVectors(f) {
		f.Add(append(append(decodePublicHex(f, v.DigestHex), decodePublicHex(f, v.PublicKeyHex)...), decodePublicHex(f, v.SignatureHex)...))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) != 130 {
			return
		}
		var digest [32]byte
		var public [33]byte
		var sig [65]byte
		copy(digest[:], raw[:32])
		copy(public[:], raw[32:65])
		copy(sig[:], raw[65:])
		s := Secp256k1Signer{}
		recovered, err := s.RecoverPublic(context.Background(), digest, sig)
		if err != nil && recovered != [33]byte{} {
			t.Fatal("error returned public result")
		}
		verified := s.Verify(context.Background(), digest, public, sig)
		if verified == nil {
			pub, e := ethcrypto.DecompressPubkey(public[:])
			if e != nil || err != nil || recovered != public || !genericECDSAVerify(pub, digest, sig) {
				t.Fatal("verification and independent ECDSA disagree")
			}
		}
	})
}
