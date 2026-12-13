//go:build linux || darwin

package command

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"golang.org/x/sys/unix"
)

type commandOptions struct {
	command, config, request, authorityState string
	operation                                domaincore.OperationID
	oldFD, newFD                             int
	passwordFD                               int // -1 means start sealed; never acquire a descriptor implicitly.
}

func instancePasswordCommand(command string) bool {
	return command == "change-instance-password" || command == "instance-password-status"
}

func parseCommandOptions(args []string) (commandOptions, error) {
	o := commandOptions{passwordFD: -1, oldFD: -1, newFD: -1}
	if len(args) == 0 || args[0] != "init" && args[0] != "run" && args[0] != "owner-pin" && args[0] != "config-check" && args[0] != "clean-storage" && !instancePasswordCommand(args[0]) {
		return o, domaincore.ErrInvalidArgument
	}
	o.command = args[0]
	if (o.command == "clean-storage" || o.command == "config-check") && (len(args) != 3 || args[1] != "--config") {
		return o, domaincore.ErrInvalidArgument
	}
	seen := make(map[string]bool)
	for i := 1; i < len(args); i += 2 {
		if i+1 >= len(args) || seen[args[i]] {
			return o, domaincore.ErrInvalidArgument
		}
		seen[args[i]] = true
		switch args[i] {
		case "--authority-state":
			if instancePasswordCommand(o.command) || o.command == "owner-pin" || args[i+1] != "lost" && args[i+1] != "old-snapshot" {
				return o, domaincore.ErrInvalidArgument
			}
			o.authorityState = args[i+1]
		case "--config":
			o.config = args[i+1]
		case "--request":
			o.request = args[i+1]
		case "--operation":
			if !instancePasswordCommand(o.command) {
				return o, domaincore.ErrInvalidArgument
			}
			o.operation = domaincore.OperationID(args[i+1])
		case "--password-fd", "--old-password-fd", "--new-password-fd":
			n, e := strconv.Atoi(args[i+1])
			if e != nil || n < 0 || n == 1 || n == 2 || n > 1<<20 || strconv.Itoa(n) != args[i+1] {
				return o, domaincore.ErrInvalidArgument
			}
			switch args[i] {
			case "--password-fd":
				if instancePasswordCommand(o.command) {
					return o, domaincore.ErrInvalidArgument
				}
				o.passwordFD = n
			case "--old-password-fd", "--new-password-fd":
				if o.command != "change-instance-password" {
					return o, domaincore.ErrInvalidArgument
				}
				if args[i] == "--old-password-fd" {
					o.oldFD = n
				} else {
					o.newFD = n
				}
			}
		default:
			return o, domaincore.ErrInvalidArgument
		}
	}
	if instancePasswordCommand(o.command) && !o.operation.Valid() || o.command == "change-instance-password" && (o.oldFD < 0 || o.newFD < 0 || o.oldFD == o.newFD) {
		return o, domaincore.ErrInvalidArgument
	}
	if o.config == "" || o.command == "init" && (o.request == "" || o.passwordFD < 0) || o.command != "init" && o.request != "" || o.command == "owner-pin" && o.passwordFD < 0 {
		return o, domaincore.ErrInvalidArgument
	}
	return o, nil
}

// Dedicated, non-terminal descriptor. Polling keeps cancellation bounded even
// when a writer never closes its pipe. Caller owns the descriptor. Bytes are
// exact: trailing newlines are part of the password, never silently stripped.
func readPasswordFD(ctx context.Context, fd int) (secretmodel.SecretBytes, error) {
	if ctx == nil || fd < 0 || fd == 1 || fd == 2 {
		return secretmodel.SecretBytes{}, domaincore.ErrInvalidArgument
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO && st.Mode&unix.S_IFMT != unix.S_IFREG {
		return secretmodel.SecretBytes{}, domaincore.ErrInvalidArgument
	}
	var data [secretmodel.MaxPasswordBytes + 1]byte
	defer clear(data[:])
	n := 0
	for {
		if err := ctx.Err(); err != nil {
			return secretmodel.SecretBytes{}, err
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err := unix.Poll(poll, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || poll[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return secretmodel.SecretBytes{}, domaincore.ErrInvalidArgument
		}
		if poll[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
			continue
		}
		count, err := unix.Read(fd, data[n:])
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return secretmodel.SecretBytes{}, domaincore.ErrInvalidArgument
		}
		n += count
		if n > secretmodel.MaxPasswordBytes {
			return secretmodel.SecretBytes{}, domaincore.ErrInvalidArgument
		}
		if count == 0 {
			if err := ctx.Err(); err != nil {
				return secretmodel.SecretBytes{}, err
			}
			return secretmodel.NewSecretBytes(data[:n])
		}
	}
}

// The installer JSON contains public intent plus the existing signed CBOR
// envelope. A flat exact-name schema avoids JSON's case-insensitive struct
// fields, ignored extras, duplicate keys, short fixed arrays and null defaults.
func decodeInitDocument(data []byte) (identitymodel.InstanceIdentityInitRequest, error) {
	var result identitymodel.InstanceIdentityInitRequest
	if len(data) > startupconfig.MaxConfigBytes || !utf8.Valid(data) {
		return result, domaincore.ErrInvalidArgument
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return result, domaincore.ErrInvalidArgument
	}
	seen := make(map[string]bool)
	var public, authorization string
	for d.More() {
		token, e = d.Token()
		name, ok := token.(string)
		if e != nil || !ok || seen[name] {
			return identitymodel.InstanceIdentityInitRequest{}, domaincore.ErrInvalidArgument
		}
		seen[name] = true
		var value *string
		if d.Decode(&value) != nil || value == nil {
			return identitymodel.InstanceIdentityInitRequest{}, domaincore.ErrInvalidArgument
		}
		switch name {
		case "instance_id":
			result.Intent.InstanceID = domaincore.InstanceID(*value)
		case "operation_id":
			result.Intent.OperationID = domaincore.OperationID(*value)
		case "node_role":
			result.Intent.NodeRole = domaincore.NodeRole(*value)
		case "environment":
			result.Intent.Environment = *value
		case "owner_public_key":
			public = *value
		case "authorization":
			authorization = *value
		default:
			return identitymodel.InstanceIdentityInitRequest{}, domaincore.ErrInvalidArgument
		}
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') {
		return identitymodel.InstanceIdentityInitRequest{}, domaincore.ErrInvalidArgument
	}
	if _, e = d.Token(); e != io.EOF || len(seen) != 6 {
		return identitymodel.InstanceIdentityInitRequest{}, domaincore.ErrInvalidArgument
	}
	pub, e := hex.DecodeString(public)
	if e != nil || len(pub) != 32 || hex.EncodeToString(pub) != public {
		return identitymodel.InstanceIdentityInitRequest{}, domaincore.ErrInvalidArgument
	}
	copy(result.Intent.OwnerPublicKey[:], pub)
	wire, e := base64.StdEncoding.Strict().DecodeString(authorization)
	if e != nil || base64.StdEncoding.EncodeToString(wire) != authorization {
		return identitymodel.InstanceIdentityInitRequest{}, domaincore.ErrInvalidArgument
	}
	c, e := canonicalcbor.New()
	if e != nil {
		return identitymodel.InstanceIdentityInitRequest{}, e
	}
	result.Authorization, e = c.DecodeSignedOwnerCommand(wire)
	if e != nil || result.Intent.Validate() != nil {
		return identitymodel.InstanceIdentityInitRequest{}, domaincore.ErrInvalidArgument
	}
	return result, nil
}
