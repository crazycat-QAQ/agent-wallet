package transport_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Library evaluation only. This listener has no MPC authorization and is never
// compiled into walletd. Production peer upgrade is introduced in items 5–7.
const testSubprotocol = "agent-wallet.mpc.v1"

func TestWebSocketDependencyBinaryPingAndCancellation(t *testing.T) {
	serverDone := make(chan error, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{testSubprotocol}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			serverDone <- err
			return
		}
		defer c.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c.SetReadLimit(1024)
		for {
			kind, data, err := c.Read(ctx)
			if err != nil {
				serverDone <- nil
				return
			}
			if err = c.Write(ctx, kind, data); err != nil {
				serverDone <- err
				return
			}
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, response, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), &websocket.DialOptions{HTTPClient: srv.Client(), Subprotocols: []string{testSubprotocol}, CompressionMode: websocket.CompressionContextTakeover})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if c.Subprotocol() != testSubprotocol || response.Header.Get("Sec-WebSocket-Extensions") != "" {
		t.Fatal("unexpected subprotocol or compression")
	}
	data := []byte{0, 0xff, 0x80, 1}
	if err = c.Write(ctx, websocket.MessageBinary, data); err != nil {
		t.Fatal(err)
	}
	kind, got, err := c.Read(ctx)
	if err != nil || kind != websocket.MessageBinary || !bytes.Equal(data, got) {
		t.Fatal("binary round trip", err)
	}
	// Ping needs an active reader on both sides to process control frames.
	readCtx, stopRead := context.WithCancel(ctx)
	readDone := make(chan error, 1)
	go func() { _, _, err := c.Read(readCtx); readDone <- err }()
	if err = c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	stopRead()
	if err = <-readDone; !errors.Is(err, context.Canceled) {
		t.Fatal("read cancellation", err)
	}
	select {
	case err = <-serverDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("server did not drain")
	}
}

func TestWebSocketDependencyReadLimit(t *testing.T) {
	result := make(chan error, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			result <- err
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(64)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, err = c.Read(ctx)
		result <- err
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), &websocket.DialOptions{HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if err = c.Write(ctx, websocket.MessageBinary, make([]byte, 65)); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-result:
		if !errors.Is(err, websocket.ErrMessageTooBig) {
			t.Fatal("oversize not rejected", err)
		}
	case <-ctx.Done():
		t.Fatal("read limit did not fire")
	}
}

func TestWebSocketDependencyOriginAndOptionalSubprotocol(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{testSubprotocol}})
		if err == nil {
			defer c.CloseNow()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _, _ = c.Read(ctx)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "wss" + strings.TrimPrefix(srv.URL, "https")
	c, response, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: srv.Client(), HTTPHeader: http.Header{"Origin": []string{"https://untrusted.invalid"}}})
	if err == nil || c != nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("cross origin was accepted")
	}
	// The upstream library permits an empty subprotocol. The future MPC adapter
	// must enforce the exact protocol before upgrade and after dialing.
	c, _, err = websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: srv.Client(), Subprotocols: []string{"unrecognized"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if c.Subprotocol() != "" {
		t.Fatal("unexpected protocol negotiation")
	}
}
