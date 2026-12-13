package local

import (
	"context"
	"errors"
	"fmt"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

type requestDTO struct {
	Wallet   string `json:"wallet"`
	Sequence uint64 `json:"sequence"`
	Nested   struct {
		Hash [2]uint64 `json:"hash"`
	} `json:"nested"`
}

func TestStrictJSONRejectsAmbiguousAndPartialRequests(t *testing.T) {
	valid := `{"wallet":"wallet-a","sequence":18446744073709551615,"nested":{"hash":[1,2]}}`
	decode := func(raw, media string, max int64) (requestDTO, error) {
		r := httptest.NewRequest("POST", "http://unix/test", strings.NewReader(raw))
		r.Header.Set("Content-Type", media)
		return DecodeJSON[requestDTO](httptest.NewRecorder(), r, max)
	}
	got, e := decode(valid, "application/json; charset=utf-8", 1024)
	if e != nil || got.Sequence != ^uint64(0) {
		t.Fatal("exact integer failed", e)
	}
	for _, raw := range []string{`null`, `[]`, valid + `{}`, strings.Replace(valid, `"wallet":"wallet-a"`, `"wallet":"a","wallet":"b"`, 1), strings.Replace(valid, `"wallet"`, `"WALLET"`, 1), strings.Replace(valid, `"wallet-a"`, `null`, 1), strings.Replace(valid, `"wallet-a"`, `"\ud800"`, 1), strings.Replace(valid, `"wallet-a"`, string([]byte{'"', 0xff, '"'}), 1), strings.Replace(valid, `[1,2]`, `[1,2,3]`, 1), strings.Replace(valid, `[1,2]`, `[1]`, 1), strings.Replace(valid, `18446744073709551615`, `18446744073709551616`, 1), strings.Replace(valid, `18446744073709551615`, `1e2`, 1), strings.Replace(valid, `[1,2]`, `[1,-2]`, 1), strings.Repeat(`{"x":`, 40) + `0` + strings.Repeat(`}`, 40)} {
		v, e := decode(raw, "application/json", 1024)
		if e == nil || !reflect.DeepEqual(v, requestDTO{}) {
			t.Fatal("ambiguous or partial JSON accepted")
		}
	}
	_, e = decode(valid, "text/plain", 1024)
	if e == nil {
		t.Fatal("wrong media accepted")
	}
	_, e = decode(valid, "application/json", 16)
	status, body := mapError(e)
	if status != 413 || body.Code != "REQUEST_TOO_LARGE" {
		t.Fatal("size error lost", e)
	}
}

func TestWalletErrorNeverGuessesSigningSafetyOrLeaksInputs(t *testing.T) {
	for _, e := range []error{core.ErrCommitUnknown, core.ErrSigningUncertain, core.ErrAuthenticationFailed, context.DeadlineExceeded, errors.New("CANARY-secret-error"), fmt.Errorf("CANARY-wrapper: %w", core.ErrVersionConflict)} {
		w := httptest.NewRecorder()
		writeError(w, e)
		if strings.Contains(w.Body.String(), "CANARY") || strings.Contains(w.Body.String(), `"safe_to_resign":true`) || strings.Contains(w.Body.String(), `"safe_to_rebroadcast":true`) {
			t.Fatal("unsafe error projection")
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("error caching enabled")
		}
	}
}

func FuzzStrictLocalJSON(f *testing.F) {
	f.Add([]byte(`{"wallet":"a","sequence":1,"nested":{"hash":[1,2]}}`))
	f.Add([]byte(`{"wallet":null}`))
	f.Add([]byte(`{"sequence":1,"sequence":2}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 8192 {
			return
		}
		r := httptest.NewRequest("POST", "http://unix/test", strings.NewReader(string(raw)))
		r.Header.Set("Content-Type", "application/json")
		v, e := DecodeJSON[requestDTO](httptest.NewRecorder(), r, 4096)
		if e != nil && !reflect.DeepEqual(v, requestDTO{}) {
			t.Fatal("partial DTO")
		}
	})
}

func TestSecretDTORequiresBase64AndClearsDecodedFailure(t *testing.T) {
	type input struct {
		Password []byte `json:"password"`
	}
	for _, raw := range []string{`{"password":[65,66]}`, `{"password":"***"}`} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		out, e := DecodeJSON[input](httptest.NewRecorder(), r, 1024)
		if e == nil || len(out.Password) != 0 {
			t.Fatal("ambiguous bytes accepted")
		}
	}
	b := []byte("CANARY-password")
	v := struct{ Password []byte }{b}
	clearDTOBytes(reflect.ValueOf(&v).Elem())
	for _, x := range b {
		if x != 0 {
			t.Fatal("owned decoded bytes not cleared")
		}
	}
}
