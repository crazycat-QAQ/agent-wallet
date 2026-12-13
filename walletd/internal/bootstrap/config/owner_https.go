package config

import (
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

// File references are installer configuration. An empty client CA selects
// server-authenticated TLS; every business operation still verifies its Owner proof.
type OwnerHTTPS struct{ ListenAddress, CertificateFile, PrivateKeyFile, ClientCAFile string }

func (o OwnerHTTPS) Validate() error {
	if o == (OwnerHTTPS{}) {
		return nil
	}
	_, port, e := net.SplitHostPort(o.ListenAddress)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if e != nil || portErr != nil || strconv.FormatUint(n, 10) != port || o.CertificateFile == "" || o.PrivateKeyFile == "" || o.CertificateFile == o.PrivateKeyFile {
		return ErrInvalidConfig
	}
	for _, p := range []string{o.CertificateFile, o.PrivateKeyFile, o.ClientCAFile} {
		if p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || strings.ContainsRune(p, 0)) {
			return ErrInvalidConfig
		}
	}
	return nil
}
