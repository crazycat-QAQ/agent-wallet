//go:build linux || darwin

package command

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

func TestInstanceCommandInputRejectsAmbiguity(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	valid, err := os.ReadFile(f.requestPath)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeInitDocument(valid)
	if err != nil || decoded.Intent != f.request.Intent || decoded.Authorization != f.request.Authorization {
		t.Fatal("valid document changed signed content")
	}
	for _, data := range [][]byte{
		[]byte(`null`), []byte(`[]`), []byte(`{}`), append(bytes.Clone(valid), []byte(` {}`)...),
		bytes.Replace(valid, []byte(`"instance_id":`), []byte(`"Instance_ID":`), 1),
		bytes.Replace(valid, []byte(`"instance_id":`), []byte(`"instance_id":"other","instance_id":`), 1),
		bytes.Replace(valid, []byte(`"environment":"test"`), []byte(`"environment":null`), 1),
		bytes.Replace(valid, []byte(`"environment":"test"`), []byte(`"environment":1`), 1),
		append([]byte(`{"password":"CANARY",`), valid[1:]...),
		bytes.Replace(valid, []byte(`"owner_public_key":"`), []byte(`"owner_public_key":"00`), 1),
		bytes.Replace(valid, []byte(`"authorization":"`), []byte(`"authorization":"?`), 1),
		bytes.Repeat([]byte{'x'}, startupconfig.MaxConfigBytes+1), []byte{0xff},
	} {
		got, err := decodeInitDocument(data)
		if err == nil || got.Intent != (identitymodel.InstanceInitIntent{}) || got.Authorization != (identitymodel.SignedOwnerCommand{}) || got.Password.Len() != 0 || strings.Contains(err.Error(), "CANARY") {
			t.Fatal("ambiguous input accepted or partial result escaped")
		}
	}
	for _, args := range [][]string{
		{"init", "--config", "x"}, {"run", "--config", "x", "--request", "y"},
		{"run", "--config", "x", "--password", "CANARY"}, {"run", "--config", "x", "--config", "y"},
		{"run", "--config", "x", "--password-fd", "1"}, {"run", "--config", "x", "--password-fd", "2"},
		{"run", "--config", "x", "--password-fd", "-1"}, {"run", "--config", "x", "--password-fd", "03"},
		{"run", "--config", "x", "--password-fd", "1048577"}, {"run", "--config", "x", "--unknown"},
	} {
		if _, err := parseCommandOptions(args); err == nil {
			t.Fatal("invalid arguments accepted")
		}
	}
}

func TestInstanceCommandPasswordBoundsAndCancellation(t *testing.T) {
	for _, value := range []string{"", strings.Repeat("p", secretmodel.MaxPasswordBytes), strings.Repeat("p", secretmodel.MaxPasswordBytes+1), "CANARY-exact-newline\n"} {
		r := passwordPipe(t, value)
		secret, err := readPasswordFD(context.Background(), int(r.Fd()))
		if len(value) == 0 || len(value) > secretmodel.MaxPasswordBytes {
			if err == nil || secret.Len() != 0 {
				t.Fatal("invalid password size accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		err = secret.Use(func(b []byte) error {
			if !bytes.Equal(b, []byte(value)) {
				t.Fatal("password bytes normalized")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		secret.Destroy()
		select {
		case <-secret.Cleared():
		default:
			t.Fatal("password not cleared")
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	started := time.Now()
	secret, err := readPasswordFD(ctx, int(r.Fd()))
	if !errors.Is(err, context.DeadlineExceeded) || secret.Len() != 0 || time.Since(started) > time.Second {
		t.Fatal("blocked password input ignored cancellation")
	}
	if _, err = readPasswordFD(context.Background(), 1); err == nil {
		t.Fatal("stdout treated as password")
	}
}

func TestInstanceCommandConfigFields(t *testing.T) {
	valid := `{"node_role":"local","instance_id":"node-a","environment":"test","data_directory":"/var/lib/walletd","development_mode":true,"minimum_owner_credential_version":2}`
	c, err := startupconfig.DecodeConfig(strings.NewReader(valid))
	if err != nil || c.InstanceID != "node-a" || c.MinimumOwnerVersion != 2 || !c.DevelopmentMode || validateCommandConfig(c) != nil {
		t.Fatal("valid startup fields rejected")
	}
	for _, extra := range []string{`"development_mode":"true"`, `"ai_uid":0`, `"ai_uid":4294967296`, `"ai_uid":null`, `"minimum_owner_credential_version":0`, `"minimum_owner_credential_version":1.0`, `"minimum_owner_credential_version":"1"`} {
		input := strings.TrimSuffix(validConfig, "}") + "," + extra + "}"
		if _, err := startupconfig.DecodeConfig(strings.NewReader(input)); !errors.Is(err, startupconfig.ErrInvalidConfig) {
			t.Fatal("invalid startup type accepted")
		}
	}
	c.DevelopmentMode = false
	if validateCommandConfig(c) == nil {
		t.Fatal("production silently accepted missing AI identity")
	}
	c.DevelopmentMode = true
	c.ListenAddress = "0.0.0.0:8080"
	if validateCommandConfig(c) == nil {
		t.Fatal("unimplemented listener was silently ignored")
	}
}

func FuzzDecodeInitDocument(f *testing.F) {
	for _, seed := range []string{`{}`, `null`, `{"password":"CANARY"}`, `{"instance_id":"a","instance_id":"b"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := decodeInitDocument(data)
		if err != nil {
			if r.Intent != (identitymodel.InstanceInitIntent{}) || r.Authorization != (identitymodel.SignedOwnerCommand{}) || r.Password.Len() != 0 {
				t.Fatal("failed decode returned partial input")
			}
		} else if r.Intent.Validate() != nil || r.Authorization.Validate() != nil || r.Password.Len() != 0 {
			t.Fatal("invalid successful document")
		}
	})
}
