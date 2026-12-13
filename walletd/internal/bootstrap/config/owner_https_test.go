package config

import (
	"strings"
	"testing"
)

func TestOwnerHTTPSConfig(t *testing.T) {
	base := `{"node_role":"policy","data_directory":"/data",`
	for _, v := range []struct {
		fields string
		ok     bool
	}{
		{`"owner_https_listen_address":"127.0.0.1:9444","owner_https_certificate_file":"/cert","owner_https_private_key_file":"/key"`, true},
		{`"owner_https_listen_address":"127.0.0.1:9444"`, false},
		{`"owner_https_client_ca_file":"/ca"`, false},
		{`"owner_https_listen_address":"127.0.0.1:443","owner_https_certificate_file":"/cert","owner_https_private_key_file":"relative"`, false}} {
		_, e := DecodeConfig(strings.NewReader(base + v.fields + "}"))
		if (e == nil) != v.ok {
			t.Fatal("wrong management listener validation", e)
		}
	}
}
