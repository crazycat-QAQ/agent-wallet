package config

import (
	"strings"
	"testing"
)

func TestPeerConfigRolesAndClosedProfiles(t *testing.T) {
	for _, raw := range []string{`{"node_role":"local","data_directory":"/var/lib/aw","peer_listen_address":"127.0.0.1:8443"}`, `{"node_role":"policy","data_directory":"/var/lib/aw","peer_endpoints":{"b":"https://b"}}`, `{"node_role":"local","data_directory":"/var/lib/aw","peer_endpoints":{"b":"http://b"}}`, `{"node_role":"local","data_directory":"/var/lib/aw","peer_endpoints":{"b":"https://b","b":"https://c"}}`} {
		if _, e := DecodeConfig(strings.NewReader(raw)); e == nil {
			t.Fatal("unsafe peer config admitted")
		}
	}
	if _, e := DecodeConfig(strings.NewReader(`{"node_role":"policy","data_directory":"/var/lib/aw","peer_listen_address":"127.0.0.1:8443"}`)); e != nil {
		t.Fatal(e)
	}
}
