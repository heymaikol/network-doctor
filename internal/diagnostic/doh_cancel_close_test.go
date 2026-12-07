package diagnostic

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
)

func TestVerifiedDoTDoesNotWaitForDoHShutdown(t *testing.T) {
	read, written, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	cert, roots := selfSignedCert(t, encryptedFixtureHost)
	dot := newPipeNet(t)
	serveDoT(t, dot, cert, dotReply{mutate: func(wire []byte) []byte {
		for _, gate := range []chan struct{}{read, written} {
			select {
			case <-gate:
			case <-release:
				return wire
			}
		}
		return wire
	}})
	ops := netops{tlsRootCAs: roots, dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":853") {
			return dot.dial(ctx, network, addr)
		}
		client, raw := net.Pipe()
		go func() {
			defer raw.Close()
			server := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			if _, err := io.Copy(io.Discard, req.Body); err != nil {
				return
			}
			_ = req.Body.Close()
			close(read)
			<-release // Do not read the TLS shutdown alert.
		}()
		return client, nil
	}}
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
		if info.Err == nil {
			close(written)
		}
	}})
	ep := encryptedDNSEndpoint{host: encryptedFixtureHost, ips: fixtureIPs, dohPort: 443, dotPort: 853}
	start := time.Now()
	result := ops.encryptedDNSProbe(ep, "scope.example.invalid")(ctx, nil)
	elapsed := time.Since(start)
	if result.Status != StatusPass || !strings.Contains(result.Detail, "DoT completed") || elapsed > healthyProbeBudget {
		t.Fatalf("verified DoT waited for DoH shutdown: %s after %s: %s", result.Status, elapsed, result.Detail)
	}
	t.Logf("verified DoT returned after %s", elapsed)
}

func TestDoHClosesSuccessfulDialAfterRequestCancellation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	ops := netops{dialContext: func(context.Context, string, string) (net.Conn, error) {
		close(entered)
		<-release
		return client, nil
	}}
	query, err := newDNSQuery("scope.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ep := encryptedDNSEndpoint{host: encryptedFixtureHost, ips: fixtureIPs, dohPort: 443}
	outcome := make(chan transportOutcome, 1)
	go func() { outcome <- ops.dohExchange(ctx, ep, query) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("test dial did not start")
	}
	cancel()
	select {
	case out := <-outcome:
		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("canceled DoH request returned %v", out.err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled DoH waited for its still-pending dial")
	}
	close(release)
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, peer); err != nil {
		t.Fatalf("connection from late successful dial did not close: %v", err)
	}
}
