package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

func loadResearcherPublicKey(ctx context.Context, value string) (*openpgp.Entity, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	var armored []byte
	if strings.HasPrefix(value, "https://") {
		var err error
		armored, err = fetchResearcherPublicKey(ctx, value)
		if err != nil {
			return nil, err
		}
	} else {
		armored = []byte(value)
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil || len(entities) != 1 {
		return nil, errors.New("researcher value must contain one valid armored public key")
	}
	entity := entities[0]
	if _, ok := entity.EncryptionKey(time.Now().UTC()); !ok {
		return nil, errors.New("researcher public key has no active encryption key")
	}
	return entity, nil
}

func fetchResearcherPublicKey(ctx context.Context, rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("researcher public-key URL must be HTTPS")
	}
	port := parsed.Port()
	if port != "" && port != "443" {
		return nil, errors.New("researcher public-key URL must use HTTPS port 443")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" || net.ParseIP(host) != nil {
		return nil, errors.New("researcher public-key URL host is invalid")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("researcher public-key host could not be resolved")
	}
	publicIPs := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		if !safePublicAddress(address.IP) {
			return nil, errors.New("researcher public-key host resolves to a non-public address")
		}
		publicIPs = append(publicIPs, append(net.IP(nil), address.IP...))
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			var lastErr error
			for _, ip := range publicIPs {
				connection, dialErr := dialer.DialContext(dialCtx, network, net.JoinHostPort(ip.String(), strconv.Itoa(443)))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, errors.New("researcher public-key request could not be created")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("researcher public key could not be fetched")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("researcher public-key server returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<10+1))
	if err != nil || len(body) > 16<<10 {
		return nil, errors.New("researcher public key is too large or unreadable")
	}
	return body, nil
}

func safePublicAddress(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	for _, raw := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32",
	} {
		if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Contains(address) {
			return false
		}
	}
	return true
}

func armorSecurityMessage(ciphertext []byte) ([]byte, error) {
	var output bytes.Buffer
	writer, err := armor.Encode(&output, openpgp.MessageType, nil)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(ciphertext); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
