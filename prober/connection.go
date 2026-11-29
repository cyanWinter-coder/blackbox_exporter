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
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
)

var (
	// errTLSHandshake marks a probe that failed while negotiating TLS, for
	// example because the peer answered with something other than TLS or
	// rejected the offered parameters.
	errTLSHandshake = errors.New("TLS handshake failed")
	// errTLSCertificate marks a TLS handshake that failed certificate
	// verification, including untrusted issuers and hostname mismatches.
	errTLSCertificate = errors.New("TLS certificate verification failed")
	// errPeerClosed marks a probe whose peer closed the connection before the
	// probe was done, either during the handshake or while reading a response.
	errPeerClosed = errors.New("peer closed the connection")
)

// dialTLS connects the transport and then performs the TLS handshake under the
// same context, so one deadline bounds the TCP connect and the TLS handshake
// together. Cancelling ctx in either phase releases the underlying socket
// immediately, because DialContext aborts the connect and HandshakeContext
// closes the connection. Every error path closes the connection, so a failed
// or abandoned handshake never leaves a half-open socket behind.
func dialTLS(ctx context.Context, dialer *net.Dialer, network, address string, tlsConfig *tls.Config) (net.Conn, error) {
	rawConn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, classifyDialError(err)
	}

	tlsConn := tls.Client(rawConn, tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		// HandshakeContext closes the connection when ctx is cancelled, but
		// not for protocol or certificate errors. Closing here covers those
		// and is safe in the cancellation case, where the socket is already
		// shut.
		_ = tlsConn.Close()
		return nil, classifyTLSError(ctx, err)
	}

	return tlsConn, nil
}

// watchContext closes conn as soon as ctx is done and returns the stop
// function. Phases that run after dialing inherit the probe deadline through
// the connection deadline, but only this watch makes cancellation interrupt
// a pending read or write. The stop function is safe to call more than once
// and must be called before the caller closes conn itself.
func watchContext(ctx context.Context, conn net.Conn) func() bool {
	return context.AfterFunc(ctx, func() {
		// The probe is cancelled, so the connection is unusable and must not
		// outlive the request.
		_ = conn.Close()
	})
}

// classifyDialError wraps errors from the transport connect phase so that a
// peer which goes away while connecting is distinguishable from a local
// failure. Other errors are returned unchanged to keep their original type,
// for example the *net.OpError the unix prober inspects for permissions.
func classifyDialError(err error) error {
	if err == nil {
		return nil
	}
	if isPeerClosed(err) {
		return fmt.Errorf("%w: %w", errPeerClosed, err)
	}
	return err
}

// classifyTLSError gives each TLS failure mode its own error identity, so
// callers can tell a protocol-level handshake failure, a certificate
// verification failure and a peer that disconnected apart with errors.Is.
// Probe timeouts and cancellations keep their timeout semantics.
func classifyTLSError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return fmt.Errorf("%w: %w", errTLSCertificate, err)
	}
	if isPeerClosed(err) {
		return fmt.Errorf("%w: %w", errPeerClosed, err)
	}
	return fmt.Errorf("%w: %w", errTLSHandshake, err)
}

// isPeerClosed reports whether err means that the remote end of the
// connection went away, as opposed to a local timeout or protocol error.
func isPeerClosed(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

// failureReason returns a short, stable label for a failed probe. It is
// logged next to the existing error field, so the three connection failure
// modes (handshake, certificate, peer disconnect) stay distinguishable in
// the probe logs without changing any existing log field or metric.
func failureReason(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	switch {
	case errors.Is(err, errTLSCertificate):
		return "tls_certificate"
	case errors.Is(err, errTLSHandshake):
		return "tls_handshake"
	case errors.Is(err, errPeerClosed):
		return "peer_closed"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timeout"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	default:
		return "connection"
	}
}
