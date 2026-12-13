package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

const stopHeader = "X-Wallet-MPC-Stop"

// ReplaceUnstarted is an explicit same-task disposition, not an automatic
// retry on IO failure. A lost response can be queried/repeated with precisely
// the same old ID and successor. Both stores must commit before Open(next).
func (t *DirectWebSocketTransport) ReplaceUnstarted(ctx context.Context, old string, next m.Descriptor) error {
	if t == nil || ctx == nil || !m.ValidSessionID(old) {
		return core.ErrInvalidArgument
	}
	ctx = storage.PeerAdmission(ctx)
	call, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	codec, e := canonicalcbor.NewMPCEnvelopeCodec()
	if e != nil {
		return e
	}
	hash, e := codec.HashDescriptor(next)
	if e != nil {
		return e
	}
	local, e := t.gate.Fence(call, t.pair, old, next, hash, nil, nil)
	if e != nil {
		return e
	}
	encoded, e := codec.EncodeDescriptor(next)
	if e != nil {
		return e
	}
	signed, e := t.codec.EncodeSignedPeerEnvelope(local)
	if e != nil || len(signed) > maxProof {
		return core.ErrInvalidMessageEncoding
	}
	endpoint, client, e := t.endpoints.HTTP(call, t.pair, t.profile)
	if e != nil {
		return e
	}
	defer client.CloseIdleConnections()
	req, e := http.NewRequestWithContext(call, "POST", endpoint+SessionPath+old+"/stop", bytes.NewReader(encoded))
	if e != nil {
		return core.ErrInvalidArgument
	}
	req.Header.Set(stopHeader, base64.StdEncoding.EncodeToString(signed))
	req.Header.Set("Content-Type", "application/cbor")
	res, e := client.Do(req)
	if e != nil {
		return core.ErrAuthenticationUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.TLS == nil || len(res.TLS.PeerCertificates) != 1 {
		return core.ErrAuthorizationDenied
	}
	stmt, e := t.peer.VerifyPeerTLS(call, res.TLS.PeerCertificates[0].Raw)
	if e != nil || stmt.Environment != next.Scope.Environment || stmt.PairingID != t.pair || stmt.Issuer != next.Policy.Device.Instance || stmt.Devices.Policy != next.Policy.Device || stmt.Devices.Local != next.Local.Device {
		return core.ErrAuthenticationFailed
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, maxProof+1))
	if e != nil || len(raw) > maxProof {
		return core.ErrInvalidMessageEncoding
	}
	remote, e := t.codec.DecodeSignedPeerEnvelope(raw)
	if e != nil {
		return core.ErrInvalidMessageEncoding
	}
	transfer, end := context.WithDeadline(call, time.UnixMilli(int64(stmt.NotAfter)))
	defer end()
	return t.gate.Transfer(transfer, t.pair, old, next, local, remote)
}
func (h *PeerMPCWebSocketHandler) stopOpening(w http.ResponseWriter, r *http.Request, stmt peer.CertificateStatement) {
	deny := func() { http.Error(w, "peer session unavailable", 403) }
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, SessionPath), "/stop")
	if r.Method != "POST" || !m.ValidSessionID(id) || r.TLS == nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 || single(r, "Content-Type") != "application/cbor" || r.ContentLength < 1 || r.ContentLength > canonicalcbor.MaxDescriptorBytes {
		deny()
		return
	}
	v := single(r, stopHeader)
	if len(v) > base64.StdEncoding.EncodedLen(maxProof) {
		deny()
		return
	}
	signed, e := base64.StdEncoding.Strict().DecodeString(v)
	if e != nil || len(signed) > maxProof {
		deny()
		return
	}
	a, e := h.codec.DecodeSignedPeerEnvelope(signed)
	if e != nil {
		deny()
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, canonicalcbor.MaxDescriptorBytes+1))
	if e != nil {
		deny()
		return
	}
	codec, e := canonicalcbor.NewMPCEnvelopeCodec()
	if e != nil {
		deny()
		return
	}
	next, e := codec.DecodeDescriptor(raw)
	if e != nil {
		deny()
		return
	}
	hash, e := codec.HashDescriptor(next)
	if e != nil {
		deny()
		return
	}
	call, cancel := context.WithDeadline(r.Context(), minDeadline(time.UnixMilli(int64(stmt.NotAfter)), time.Now().Add(handshakeTimeout)))
	defer cancel()
	b, e := h.gate.Fence(call, stmt.PairingID, id, next, hash, &stmt, &a)
	if e != nil {
		deny()
		return
	}
	if e = h.gate.Transfer(call, stmt.PairingID, id, next, a, b); e != nil {
		deny()
		return
	}
	receipt, e := h.codec.EncodeSignedPeerEnvelope(b)
	if e != nil || len(receipt) > maxProof {
		deny()
		return
	}
	w.Header().Set("Content-Type", "application/cbor")
	w.Write(receipt)
}
