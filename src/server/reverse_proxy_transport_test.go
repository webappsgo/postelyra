package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type proxyResolverResult struct {
	addresses []net.IPAddr
	err       error
}

type fakeProxyResolver struct {
	mu      sync.Mutex
	results []proxyResolverResult
	calls   []string
}

func (r *fakeProxyResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, host)
	if len(r.results) == 0 {
		return nil, nil
	}
	result := r.results[0]
	if len(r.results) > 1 {
		r.results = r.results[1:]
	}
	return result.addresses, result.err
}

func (r *fakeProxyResolver) callsSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

type recordingProxyDialer struct {
	mu          sync.Mutex
	addresses   []string
	connections []net.Conn
	err         error
}

func (d *recordingProxyDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addresses = append(d.addresses, address)
	if d.err != nil {
		return nil, d.err
	}
	local, peer := net.Pipe()
	d.connections = append(d.connections, local, peer)
	return local, nil
}

func (d *recordingProxyDialer) addressesSnapshot() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addresses...)
}

func (d *recordingProxyDialer) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, connection := range d.connections {
		_ = connection.Close()
	}
}

func TestParseReverseProxyUpstream(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "HTTP hostname", input: "http://mail-internal:8080", want: "http://mail-internal:8080"},
		{name: "HTTPS normalized hostname", input: "HTTPS://Internal.Example.:8443/", want: "https://internal.example:8443"},
		{name: "IPv6 private literal", input: "http://[fd12:3456::1]:8080", want: "http://[fd12:3456::1]:8080"},
		{name: "user information", input: "http://user:password@internal.example", wantErr: true},
		{name: "query", input: "http://internal.example/?target=other", wantErr: true},
		{name: "empty query", input: "http://internal.example/?", wantErr: true},
		{name: "fragment", input: "http://internal.example/#fragment", wantErr: true},
		{name: "base path", input: "http://internal.example/app", wantErr: true},
		{name: "encoded base path", input: "http://internal.example/%2f", wantErr: true},
		{name: "unsupported scheme", input: "ftp://internal.example", wantErr: true},
		{name: "invalid port", input: "http://internal.example:70000", wantErr: true},
		{name: "IPv6 zone", input: "http://[fe80::1%25eth0]", wantErr: true},
		{name: "missing host", input: "http:///", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			upstream, err := parseReverseProxyUpstream(test.input)
			if test.wantErr {
				if err == nil {
					t.Fatal("expected URL validation error")
				}
				return
			}
			if err != nil {
				t.Fatalf("parseReverseProxyUpstream() error = %v", err)
			}
			if got := upstream.String(); got != test.want {
				t.Fatalf("normalized upstream = %q, want %q", got, test.want)
			}
		})
	}
}

func TestReverseProxyTransportIgnoresAmbientProxyEnvironment(t *testing.T) {
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, "http://127.0.0.1:3128")
	}
	transport := newReverseProxyTransportWith(&fakeProxyResolver{}, &recordingProxyDialer{})
	if transport.Proxy != nil {
		t.Fatal("reverse proxy transport must not use environment-configured proxies")
	}
}

func TestReverseProxyTransportRejectsInvalidResolvedAddresses(t *testing.T) {
	tests := []struct {
		name string
		ips  []net.IPAddr
	}{
		{name: "public IPv4", ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}}},
		{name: "public IPv6", ips: []net.IPAddr{{IP: net.ParseIP("2001:4860:4860::8888")}}},
		{name: "carrier-grade NAT", ips: []net.IPAddr{{IP: net.ParseIP("100.64.0.1")}}},
		{name: "link-local IPv4", ips: []net.IPAddr{{IP: net.ParseIP("169.254.10.4")}}},
		{name: "link-local IPv6", ips: []net.IPAddr{{IP: net.ParseIP("fe80::4")}}},
		{name: "unspecified", ips: []net.IPAddr{{IP: net.ParseIP("0.0.0.0")}}},
		{name: "multicast", ips: []net.IPAddr{{IP: net.ParseIP("224.0.0.1")}}},
		{name: "mixed private and public", ips: []net.IPAddr{{IP: net.ParseIP("10.2.3.4")}, {IP: net.ParseIP("203.0.113.9")}}},
		{name: "IPv6 zone", ips: []net.IPAddr{{IP: net.ParseIP("fe80::4"), Zone: "eth0"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolver := &fakeProxyResolver{results: []proxyResolverResult{{addresses: test.ips}}}
			dialer := &recordingProxyDialer{}
			transport := newReverseProxyTransportWith(resolver, dialer)
			_, err := transport.DialContext(context.Background(), "tcp", "upstream.internal:8080")
			if err == nil {
				t.Fatal("expected private-network validation error")
			}
			if got := dialer.addressesSnapshot(); len(got) != 0 {
				t.Fatalf("dialer called for rejected address: %v", got)
			}
		})
	}
}

func TestReverseProxyTransportRejectsPublicIPLiteralWithoutLookup(t *testing.T) {
	resolver := &fakeProxyResolver{}
	dialer := &recordingProxyDialer{}
	transport := newReverseProxyTransportWith(resolver, dialer)
	_, err := transport.DialContext(context.Background(), "tcp", "203.0.113.9:8080")
	if err == nil {
		t.Fatal("expected public IP literal to be rejected")
	}
	if got := resolver.callsSnapshot(); len(got) != 0 {
		t.Fatalf("IP literal unexpectedly used DNS: %v", got)
	}
	if got := dialer.addressesSnapshot(); len(got) != 0 {
		t.Fatalf("dialer called for public IP literal: %v", got)
	}
}

func TestReverseProxyTransportAllowsAndPinsPrivateAddresses(t *testing.T) {
	resolver := &fakeProxyResolver{results: []proxyResolverResult{{addresses: []net.IPAddr{
		{IP: net.ParseIP("10.20.30.40")},
		{IP: net.ParseIP("fd12:3456::1")},
	}}}}
	dialer := &recordingProxyDialer{}
	defer dialer.close()
	transport := newReverseProxyTransportWith(resolver, dialer)
	connection, err := transport.DialContext(context.Background(), "tcp", "upstream.internal:8443")
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	_ = connection.Close()
	if got, want := dialer.addressesSnapshot(), []string{"10.20.30.40:8443"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("dialed addresses = %v, want %v", got, want)
	}
	if got, want := resolver.callsSnapshot(), []string{"upstream.internal"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resolver calls = %v, want %v", got, want)
	}
}

func TestReverseProxyTransportReResolvesAndPinsEachDial(t *testing.T) {
	resolver := &fakeProxyResolver{results: []proxyResolverResult{
		{addresses: []net.IPAddr{{IP: net.ParseIP("10.0.0.11")}}},
		{addresses: []net.IPAddr{{IP: net.ParseIP("10.0.0.12")}}},
	}}
	dialer := &recordingProxyDialer{}
	defer dialer.close()
	transport := newReverseProxyTransportWith(resolver, dialer)
	for index := 0; index < 2; index++ {
		connection, err := transport.DialContext(context.Background(), "tcp", "service.internal:8080")
		if err != nil {
			t.Fatalf("DialContext() error = %v", err)
		}
		_ = connection.Close()
	}
	if got, want := dialer.addressesSnapshot(), []string{"10.0.0.11:8080", "10.0.0.12:8080"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("dialed addresses = %v, want %v", got, want)
	}
	if got, want := resolver.callsSnapshot(), []string{"service.internal", "service.internal"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resolver calls = %v, want %v", got, want)
	}
}

func TestReverseProxyTransportRejectsDNSRebindingToPublicAddress(t *testing.T) {
	resolver := &fakeProxyResolver{results: []proxyResolverResult{
		{addresses: []net.IPAddr{{IP: net.ParseIP("10.0.0.11")}}},
		{addresses: []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}}},
	}}
	dialer := &recordingProxyDialer{}
	defer dialer.close()
	transport := newReverseProxyTransportWith(resolver, dialer)

	connection, err := transport.DialContext(context.Background(), "tcp", "service.internal:8080")
	if err != nil {
		t.Fatalf("initial private dial failed: %v", err)
	}
	_ = connection.Close()

	if _, err := transport.DialContext(context.Background(), "tcp", "service.internal:8080"); err == nil {
		t.Fatal("second dial accepted a public address after DNS changed")
	}
	if got, want := dialer.addressesSnapshot(), []string{"10.0.0.11:8080"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("dialed addresses = %v, want only the initially validated private address %v", got, want)
	}
	if got, want := resolver.callsSnapshot(), []string{"service.internal", "service.internal"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resolver calls = %v, want %v", got, want)
	}
}

func TestReverseProxyTransportStreamsRequestAndResponse(t *testing.T) {
	requestStarted := make(chan struct{})
	continueResponse := make(chan struct{})
	releaseResponse := func() {
		select {
		case <-continueResponse:
		default:
			close(continueResponse)
		}
	}
	t.Cleanup(releaseResponse)
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		one := make([]byte, 1)
		if _, err := io.ReadFull(r.Body, one); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		close(requestStarted)
		<-continueResponse
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "second")
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	bodyReader, bodyWriter := io.Pipe()
	t.Cleanup(func() {
		if err := bodyReader.Close(); err != nil {
			t.Errorf("close request body reader: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := bodyWriter.Close(); err != nil {
			t.Errorf("close request body writer: %v", err)
		}
	})
	request, err := http.NewRequest(http.MethodPost, "http://"+listener.Addr().String()+"/stream", bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	firstChunk := bytes.Repeat([]byte("a"), 256<<10)
	request.ContentLength = int64(len(firstChunk) + len("rest"))
	transport := newReverseProxyTransport()
	defer transport.CloseIdleConnections()
	responseChannel := make(chan struct {
		response *http.Response
		err      error
	}, 1)
	go func() {
		response, roundTripErr := transport.RoundTrip(request)
		responseChannel <- struct {
			response *http.Response
			err      error
		}{response: response, err: roundTripErr}
	}()
	if _, err := bodyWriter.Write(firstChunk); err != nil {
		t.Fatal(err)
	}
	var result struct {
		response *http.Response
		err      error
	}
	select {
	case result = <-responseChannel:
	case <-time.After(2 * time.Second):
		t.Fatal("transport buffered the open request body before returning response headers")
	}
	if result.err != nil {
		t.Fatalf("RoundTrip() error = %v", result.err)
	}
	if result.response.StatusCode != http.StatusAccepted {
		t.Fatalf("response status = %d, want %d", result.response.StatusCode, http.StatusAccepted)
	}
	firstResponse := make([]byte, len("first"))
	if _, err := io.ReadFull(result.response.Body, firstResponse); err != nil {
		t.Fatalf("read first streamed response chunk: %v", err)
	}
	if string(firstResponse) != "first" {
		t.Fatalf("first response chunk = %q, want %q", firstResponse, "first")
	}
	select {
	case <-requestStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive request bytes before body completion")
	}
	releaseResponse()
	if _, err := bodyWriter.Write([]byte("rest")); err != nil {
		t.Fatal(err)
	}
	if err := bodyWriter.Close(); err != nil {
		t.Fatal(err)
	}
	remaining, err := io.ReadAll(result.response.Body)
	if err != nil {
		t.Fatalf("read remaining streamed response: %v", err)
	}
	if string(remaining) != "second" {
		t.Fatalf("remaining response = %q, want %q", remaining, "second")
	}
	_ = result.response.Body.Close()
}

func TestReverseProxyTransportPreservesTLSHostIdentity(t *testing.T) {
	certificate, roots := proxyTestCertificate(t, "upstream.internal")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverName := make(chan string, 1)
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			serverName <- r.TLS.ServerName
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	})
	go func() { _ = server.Serve(tlsListener) }()
	t.Cleanup(func() { _ = server.Close() })

	resolver := &fakeProxyResolver{results: []proxyResolverResult{{addresses: []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}}}}
	transport := newReverseProxyTransportWith(resolver, systemProxyDialer{dialer: net.Dialer{Timeout: 2 * time.Second}})
	transport.TLSClientConfig.RootCAs = roots
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 3 * time.Second}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get("https://upstream.internal:" + port + "/")
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("response status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	select {
	case got := <-serverName:
		if got != "upstream.internal" {
			t.Fatalf("TLS server name = %q, want %q", got, "upstream.internal")
		}
	case <-time.After(time.Second):
		t.Fatal("upstream did not observe a TLS server name")
	}
}

func TestReverseProxyTransportUsesHTTP2ForHTTPSUpstream(t *testing.T) {
	certificate, roots := proxyTestCertificate(t, "upstream.internal")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("upstream protocol = %q, want HTTP/2", r.Proto)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)

	address, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	resolver := &fakeProxyResolver{results: []proxyResolverResult{{addresses: []net.IPAddr{{IP: net.ParseIP(address)}}}}}
	transport := newReverseProxyTransportWith(resolver, systemProxyDialer{dialer: net.Dialer{Timeout: 2 * time.Second}})
	transport.TLSClientConfig.RootCAs = roots
	defer transport.CloseIdleConnections()

	response, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get("https://upstream.internal:" + port + "/")
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	t.Cleanup(func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	})
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("response status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	if response.ProtoMajor != 2 {
		t.Fatalf("response protocol = %q, want HTTP/2", response.Proto)
	}
}

func TestReverseProxyTransportConfiguration(t *testing.T) {
	transport := newReverseProxyTransport()
	if transport.Proxy != nil {
		t.Fatal("transport must not use environment proxy settings")
	}
	if !transport.DisableCompression {
		t.Fatal("transport must preserve upstream compression headers and response bytes")
	}
	if !transport.ForceAttemptHTTP2 {
		t.Fatal("transport must support HTTP/2 for HTTPS upstreams")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("transport must verify HTTPS upstreams and require TLS 1.2 or newer")
	}
	if transport.TLSClientConfig.ServerName != "" {
		t.Fatal("transport must infer SNI and hostname verification from the upstream URL")
	}
	if transport.TLSHandshakeTimeout <= 0 || transport.ResponseHeaderTimeout <= 0 || transport.MaxConnsPerHost <= 0 || transport.IdleConnTimeout <= 0 {
		t.Fatal("transport must set bounded handshake, response-header, connection, and idle settings")
	}
}

func proxyTestCertificate(t *testing.T, hostname string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: hostname},
		DNSNames:              []string{hostname},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pemEncodeCertificate(certificateDER)
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM := pemEncodePrivateKey(privateKeyDER)
	certificate, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	parsedCertificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsedCertificate)
	return certificate, roots
}

func pemEncodeCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pemEncodePrivateKey(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestValidProxyHostRejectsMalformedNames(t *testing.T) {
	for _, host := range []string{"", "bad host", "bad..host", "-bad.example", "bad-.example", "bad.example/other", "bad.example%25zone", "bad_example"} {
		if validProxyHost(host) {
			t.Errorf("validProxyHost(%q) = true, want false", host)
		}
	}
	for _, host := range []string{"internal", "mail.internal", "xn--bcher-kva.internal", "127.0.0.1", "fd12:3456::1"} {
		if !validProxyHost(host) {
			t.Errorf("validProxyHost(%q) = false, want true", host)
		}
	}
}

func TestReverseProxyTransportUsesValidatedHTTPAuthority(t *testing.T) {
	upstream, err := parseReverseProxyUpstream("https://UPSTREAM.INTERNAL:9443/")
	if err != nil {
		t.Fatal(err)
	}
	requestURL := &url.URL{Scheme: upstream.Scheme, Host: upstream.Host, Path: "/health"}
	if got, want := requestURL.Host, "upstream.internal:9443"; got != want {
		t.Fatalf("request authority = %q, want %q", got, want)
	}
}
