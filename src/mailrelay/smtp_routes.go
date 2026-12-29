package mailrelay

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

var (
	ErrSMTPNullMX    = errors.New("recipient domain does not accept mail")
	ErrSMTPInvalidMX = errors.New("recipient domain has invalid MX records")
)

type SMTPRouteTarget struct {
	Host       string
	Preference uint16
	Address    net.IPAddr
}

type smtpDNSResolver interface {
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
	LookupCNAME(context.Context, string) (string, error)
}

type systemSMTPResolver struct {
	resolver *net.Resolver
}

func (r systemSMTPResolver) LookupMX(ctx context.Context, domain string) ([]*net.MX, error) {
	return r.resolver.LookupMX(ctx, domain)
}

func (r systemSMTPResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return r.resolver.LookupIPAddr(ctx, host)
}

func (r systemSMTPResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return r.resolver.LookupCNAME(ctx, host)
}

func ResolveSMTPRoute(ctx context.Context, recipientDomain string) ([]SMTPRouteTarget, error) {
	return resolveSMTPRoute(ctx, systemSMTPResolver{resolver: net.DefaultResolver}, recipientDomain)
}

func resolveSMTPRoute(ctx context.Context, resolver smtpDNSResolver, recipientDomain string) ([]SMTPRouteTarget, error) {
	if ctx == nil || resolver == nil {
		return nil, errors.New("SMTP route lookup requires a context and DNS resolver")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if literal, ok, err := parseSMTPAddressLiteral(recipientDomain); ok || err != nil {
		if err != nil {
			return nil, err
		}
		return []SMTPRouteTarget{{Host: literal.IP.String(), Address: literal}}, nil
	}
	domain, err := normalizeSMTPDomain(recipientDomain)
	if err != nil {
		return nil, err
	}
	canonical, err := resolver.LookupCNAME(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("lookup SMTP recipient domain %s: %w", domain, err)
	}
	domain, err = normalizeSMTPDomain(canonical)
	if err != nil {
		return nil, err
	}
	mxRecords, err := resolver.LookupMX(ctx, domain)
	if err != nil {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			return nil, fmt.Errorf("lookup SMTP MX records for %s: %w", domain, err)
		}
		mxRecords = nil
	}
	if len(mxRecords) == 0 {
		return resolveSMTPRouteHost(ctx, resolver, domain, 0)
	}
	mxRecords = append([]*net.MX(nil), mxRecords...)
	for _, record := range mxRecords {
		if record == nil {
			return nil, ErrSMTPInvalidMX
		}
		if strings.TrimSpace(record.Host) == "." {
			if len(mxRecords) == 1 && record.Pref == 0 {
				return nil, ErrSMTPNullMX
			}
			return nil, ErrSMTPInvalidMX
		}
	}
	sort.SliceStable(mxRecords, func(i, j int) bool { return mxRecords[i].Pref < mxRecords[j].Pref })
	if err := shuffleEqualPreferenceMX(mxRecords); err != nil {
		return nil, fmt.Errorf("order equal-preference SMTP MX records: %w", err)
	}
	targets := make([]SMTPRouteTarget, 0)
	for _, record := range mxRecords {
		host, err := normalizeSMTPDomain(record.Host)
		if err != nil {
			continue
		}
		canonical, err := resolver.LookupCNAME(ctx, host)
		if err != nil || normalizeDNSName(canonical) != host {
			continue
		}
		hostTargets, err := resolveSMTPRouteHost(ctx, resolver, host, record.Pref)
		if err != nil {
			continue
		}
		targets = append(targets, hostTargets...)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no usable SMTP MX address for %s", domain)
	}
	return targets, nil
}

func resolveSMTPRouteHost(ctx context.Context, resolver smtpDNSResolver, host string, preference uint16) ([]SMTPRouteTarget, error) {
	addresses, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("lookup SMTP host addresses for %s: %w", host, err)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("SMTP host %s has no addresses", host)
	}
	targets := make([]SMTPRouteTarget, 0, len(addresses))
	seen := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		if address.IP == nil {
			continue
		}
		key := address.String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, SMTPRouteTarget{Host: host, Preference: preference, Address: address})
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("SMTP host %s has no usable addresses", host)
	}
	return targets, nil
}

func normalizeSMTPDomain(domain string) (string, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" || strings.ContainsAny(domain, "\r\n\x00 /\\") {
		return "", errors.New("SMTP recipient domain is invalid")
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil || ascii == "" || len(ascii) > 253 {
		return "", errors.New("SMTP recipient domain is invalid")
	}
	return strings.ToLower(ascii), nil
}

func parseSMTPAddressLiteral(value string) (net.IPAddr, bool, error) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "[") && !strings.HasSuffix(value, "]") {
		return net.IPAddr{}, false, nil
	}
	if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
		return net.IPAddr{}, true, errors.New("SMTP address literal is invalid")
	}
	literal := value[1 : len(value)-1]
	if strings.HasPrefix(strings.ToLower(literal), "ipv6:") {
		ip := net.ParseIP(literal[len("IPv6:"):])
		if ip == nil || ip.To4() != nil {
			return net.IPAddr{}, true, errors.New("SMTP IPv6 address literal is invalid")
		}
		return net.IPAddr{IP: ip}, true, nil
	}
	ip := net.ParseIP(literal)
	if ip == nil || ip.To4() == nil {
		return net.IPAddr{}, true, errors.New("SMTP IPv4 address literal is invalid")
	}
	return net.IPAddr{IP: ip.To4()}, true, nil
}

func normalizeDNSName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func shuffleEqualPreferenceMX(records []*net.MX) error {
	for start := 0; start < len(records); {
		end := start + 1
		for end < len(records) && records[end].Pref == records[start].Pref {
			end++
		}
		for index := end - 1; index > start; index-- {
			swap, err := rand.Int(rand.Reader, big.NewInt(int64(index-start+1)))
			if err != nil {
				return err
			}
			other := start + int(swap.Int64())
			records[index], records[other] = records[other], records[index]
		}
		start = end
	}
	return nil
}
