// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prober

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	pconfig "github.com/prometheus/common/config"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

// testKeyPair generates a self-signed certificate valid for localhost and
// returns it together with its PEM encoding.
func testKeyPair(t *testing.T) (tls.Certificate, []byte, []byte) {
	t.Helper()
	tmpl := generateCertificateTemplate(time.Now().Add(time.Hour), true)
	_, certPEM, key := generateSelfSignedCertificate(tmpl)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("Failed to decode TLS testing keypair: %s", err)
	}
	return cert, certPEM, keyPEM
}

// TestTCPTLSHandshakeContextCancelsConnection checks that cancelling the
// probe while the TLS handshake is in progress closes the underlying TCP
// connection instead of leaving it open until the deadline.
func TestTCPTLSHandshakeContextCancelsConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	// The server accepts but never speaks TLS, so the client blocks in the
	// handshake until it is cancelled.
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- conn
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	module := config.Module{TCP: config.TCPProbe{
		TLS:                true,
		IPProtocol:         "ip4",
		IPProtocolFallback: true,
		TLSConfig:          pconfig.TLSConfig{InsecureSkipVerify: true},
	}}

	result := make(chan bool, 1)
	go func() {
		result <- ProbeTCP(ctx, ln.Addr().String(), module, prometheus.NewRegistry(), promslog.NewNopLogger())
	}()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("server never accepted the connection")
	}
	if serverConn == nil {
		t.Fatal("listener closed before accepting")
	}
	t.Cleanup(func() { serverConn.Close() })

	// Cancel the probe while the handshake is stalled.
	cancel()

	select {
	case ok := <-result:
		if ok {
			t.Fatal("probe reported success after cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not return after cancellation")
	}

	// The prober must have closed the socket; the server sees EOF promptly.
	if err := serverConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := serverConn.Read(make([]byte, 1)); err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatal("prober left the connection open after cancellation")
		}
	}
}

// TestTCPTLSHandshakeFailureClosesConnection checks that a handshake rejected
// by the peer fails the probe and releases the socket.
func TestTCPTLSHandshakeFailureClosesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		// Answer the TLS ClientHello with plain text, which the client rejects
		// as not a TLS handshake. Keep the socket open until the client leaves.
		conn.Write([]byte("not a TLS server\n"))
		_, err = io.Copy(io.Discard, conn)
		serverDone <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	module := config.Module{TCP: config.TCPProbe{
		TLS:                true,
		IPProtocol:         "ip4",
		IPProtocolFallback: true,
		TLSConfig:          pconfig.TLSConfig{InsecureSkipVerify: true},
	}}

	if ProbeTCP(ctx, ln.Addr().String(), module, prometheus.NewRegistry(), promslog.NewNopLogger()) {
		t.Fatal("probe succeeded against a non-TLS server")
	}

	select {
	case err := <-serverDone:
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				t.Fatal("prober did not close the connection after the handshake failed")
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("prober did not close the connection after the handshake failed")
	}
}

// TestDialTLSErrorClassification checks that handshake, certificate and peer
// disconnection failures are distinguishable with errors.Is.
func TestDialTLSErrorClassification(t *testing.T) {
	cert, _, _ := testKeyPair(t)

	tests := []struct {
		name    string
		server  func(net.Conn) error
		client  pconfig.TLSConfig
		wantErr error
	}{
		{
			name: "certificate verification failure",
			server: func(conn net.Conn) error {
				tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
				defer tlsConn.Close()
				return tlsConn.Handshake()
			},
			// No CA configured, so the self-signed leaf is untrusted.
			client:  pconfig.TLSConfig{ServerName: "localhost"},
			wantErr: errTLSCertificate,
		},
		{
			name: "server speaks non-TLS",
			server: func(conn net.Conn) error {
				conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				io.Copy(io.Discard, conn)
				return nil
			},
			client:  pconfig.TLSConfig{InsecureSkipVerify: true},
			wantErr: errTLSHandshake,
		},
		{
			name: "server closes during handshake",
			server: func(net.Conn) error {
				return nil
			},
			client:  pconfig.TLSConfig{InsecureSkipVerify: true},
			wantErr: errPeerClosed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("Error listening on socket: %s", err)
			}
			defer ln.Close()

			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = tc.server(conn)
			}()

			tlsConfig, err := pconfig.NewTLSConfig(&tc.client)
			if err != nil {
				t.Fatalf("Error creating TLS config: %s", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := dialTLS(ctx, &net.Dialer{}, "tcp4", ln.Addr().String(), tlsConfig)
			if err == nil {
				conn.Close()
				t.Fatal("expected an error, got none")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error %q is not %v", err, tc.wantErr)
			}
		})
	}
}

// TestDialTLSContextError checks that a probe timeout is reported as a
// context error rather than as a handshake failure.
func TestDialTLSContextError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Never complete the handshake; wait for the client to leave.
		io.Copy(io.Discard, conn)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	conn, err := dialTLS(ctx, &net.Dialer{}, "tcp4", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v; want %v", err, context.DeadlineExceeded)
	}
	if errors.Is(err, errTLSHandshake) || errors.Is(err, errTLSCertificate) || errors.Is(err, errPeerClosed) {
		t.Fatalf("timeout was misclassified: %v", err)
	}
}

// TestProbeTCPRepeatedProbesAreIndependent checks that concurrent probes each
// get their own connection and registry, and that every connection is
// released.
func TestProbeTCPRepeatedProbesAreIndependent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	// Server: send one line and wait for the probe to close the connection.
	closed := make(chan struct{}, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				fmt.Fprint(conn, "OK\n")
				io.Copy(io.Discard, conn)
				closed <- struct{}{}
			}(conn)
		}
	}()

	module := config.Module{TCP: config.TCPProbe{
		IPProtocol:         "ip4",
		IPProtocolFallback: true,
		QueryResponse: []config.QueryResponse{
			{Expect: config.MustNewRegexp("^OK$")},
		},
	}}

	const probes = 4
	results := make(chan bool, probes)
	for range probes {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			results <- ProbeTCP(ctx, ln.Addr().String(), module, prometheus.NewRegistry(), promslog.NewNopLogger())
		}()
	}
	for range probes {
		select {
		case ok := <-results:
			if !ok {
				t.Fatal("probe failed")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("probe did not finish")
		}
	}

	// Every probe closes its own connection.
	for i := range probes {
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d probe connections were closed", i, probes)
		}
	}
}

// TestProbeTCPPeerCloseIsFailure checks that a peer which accepts and then
// disconnects before sending the expected response fails the probe.
func TestProbeTCPPeerCloseIsFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		conn.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	module := config.Module{TCP: config.TCPProbe{
		IPProtocol:         "ip4",
		IPProtocolFallback: true,
		QueryResponse: []config.QueryResponse{
			{Expect: config.MustNewRegexp("^OK$")},
		},
	}}

	registry := prometheus.NewRegistry()
	if ProbeTCP(ctx, ln.Addr().String(), module, registry, promslog.NewNopLogger()) {
		t.Fatal("probe succeeded although the peer closed the connection")
	}
}

// TestProbeTCPCancellationIsFailure checks that a probe cancelled while it is
// waiting for the response is reported as a failure and releases the socket.
func TestProbeTCPCancellationIsFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sawClose := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Cancel only once the probe has sent its query, so the probe is
		// blocked reading the response when cancellation happens.
		if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
			close(sawClose)
			return
		}
		cancel()
		io.Copy(io.Discard, conn)
		close(sawClose)
	}()

	module := config.Module{TCP: config.TCPProbe{
		IPProtocol:         "ip4",
		IPProtocolFallback: true,
		QueryResponse: []config.QueryResponse{
			{Send: "HELLO"},
			{Expect: config.MustNewRegexp("^OK$")},
		},
	}}

	if ProbeTCP(ctx, ln.Addr().String(), module, prometheus.NewRegistry(), promslog.NewNopLogger()) {
		t.Fatal("probe succeeded although it was cancelled")
	}

	select {
	case <-sawClose:
	case <-time.After(5 * time.Second):
		t.Fatal("prober left the connection open after cancellation")
	}
}

// TestProbeConnectedCancelledBeforeReturn checks the post-check directly: a
// context that is already cancelled after successful response matching must
// turn the probe into a failure.
func TestProbeConnectedCancelledBeforeReturn(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()

	go func() {
		if _, err := bufio.NewReader(peer).ReadString('\n'); err != nil {
			return
		}
		fmt.Fprint(peer, "OK\n")
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	module := config.Module{TCP: config.TCPProbe{
		QueryResponse: []config.QueryResponse{
			{Send: "HELLO"},
			{Expect: config.MustNewRegexp("^OK$")},
		},
	}}

	// Cancel before calling so the steps still run (SetDeadline and the reads
	// use the connection deadline, not ctx) and the post-check observes it.
	cancel()

	if probeConnected(ctx, "test", conn, module, "tcp", prometheus.NewRegistry(), promslog.NewNopLogger()) {
		t.Fatal("probe succeeded although its context was cancelled")
	}
}

// TestProbeUnixPeerCloseIsFailure mirrors TestProbeTCPPeerCloseIsFailure for
// unix sockets, which share the connection lifecycle.
func TestProbeUnixPeerCloseIsFailure(t *testing.T) {
	socketPath := t.TempDir() + "/test.sock"
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		conn.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	module := config.Module{Unix: config.UnixProbe{
		QueryResponse: []config.QueryResponse{
			{Expect: config.MustNewRegexp("^OK$")},
		},
	}}

	if ProbeUnix(ctx, socketPath, module, prometheus.NewRegistry(), promslog.NewNopLogger()) {
		t.Fatal("probe succeeded although the peer closed the connection")
	}
}

// TestProbeTCPStartTLSCancellationClosesConnection checks that cancelling a
// STARTTLS probe mid-handshake releases the underlying connection.
func TestProbeTCPStartTLSCancellationClosesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	sawClose := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Complete the plain-text preamble, then stay silent during the
		// upgrade handshake and wait for the client to close.
		fmt.Fprintf(conn, "220 ready\n")
		if _, err := conn.Read(make([]byte, 64)); err != nil {
			close(sawClose)
			return
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.Copy(io.Discard, conn)
		close(sawClose)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	module := config.Module{TCP: config.TCPProbe{
		IPProtocol:         "ip4",
		IPProtocolFallback: true,
		TLSConfig:          pconfig.TLSConfig{InsecureSkipVerify: true},
		QueryResponse: []config.QueryResponse{
			{Expect: config.MustNewRegexp("^220")},
			{Send: "STARTTLS", StartTLS: true},
		},
	}}

	result := make(chan bool, 1)
	go func() {
		result <- ProbeTCP(ctx, ln.Addr().String(), module, prometheus.NewRegistry(), promslog.NewNopLogger())
	}()

	// Give the probe time to send STARTTLS and enter the upgrade handshake.
	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case ok := <-result:
		if ok {
			t.Fatal("probe reported success after cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not return after cancellation")
	}

	select {
	case <-sawClose:
	case <-time.After(5 * time.Second):
		t.Fatal("prober left the STARTTLS connection open after cancellation")
	}
}
