package mailrelay

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

type fakeSMTPResolver struct {
	mx         []*net.MX
	mxErr      error
	mxByDomain map[string][]*net.MX
	addresses  map[string][]net.IPAddr
	addressErr map[string]error
	cnames     map[string]string
	cnameErr   map[string]error
	queries    []string
	mxQueries  []string
}

func (r *fakeSMTPResolver) LookupMX(_ context.Context, domain string) ([]*net.MX, error) {
	r.mxQueries = append(r.mxQueries, domain)
	if records, ok := r.mxByDomain[domain]; ok {
		return records, nil
	}
	return r.mx, r.mxErr
}

func (r *fakeSMTPResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.queries = append(r.queries, host)
	return r.addresses[host], r.addressErr[host]
}

func (r *fakeSMTPResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	if err := r.cnameErr[host]; err != nil {
		return "", err
	}
	if canonical, ok := r.cnames[host]; ok {
		return canonical, nil
	}
	return host + ".", nil
}

func TestResolveSMTPRouteOrdersMXAndAddressFallback(t *testing.T) {
	resolver := &fakeSMTPResolver{
		mx: []*net.MX{{Host: "mx-later.example.test.", Pref: 20}, {Host: "mx-a.example.test.", Pref: 10}, {Host: "mx-b.example.test.", Pref: 10}},
		addresses: map[string][]net.IPAddr{
			"mx-a.example.test":     {{IP: net.ParseIP("192.0.2.10")}, {IP: net.ParseIP("2001:db8::10")}},
			"mx-b.example.test":     {{IP: net.ParseIP("192.0.2.11")}},
			"mx-later.example.test": {{IP: net.ParseIP("192.0.2.20")}},
		},
		cnames: map[string]string{},
	}
	targets, err := resolveSMTPRoute(context.Background(), resolver, "example.test")
	if err != nil {
		t.Fatalf("resolveSMTPRoute: %v", err)
	}
	if len(targets) != 4 {
		t.Fatalf("resolved target count = %d, want 4", len(targets))
	}
	if targets[0].Preference != 10 || targets[1].Preference != 10 || targets[2].Preference != 10 || targets[3].Preference != 20 {
		t.Fatalf("MX preference order = %#v", targets)
	}
	if targets[0].Host == "mx-later.example.test" || targets[1].Host == "mx-later.example.test" || targets[2].Host == "mx-later.example.test" {
		t.Fatalf("higher preference MX was tried before lower preference records: %#v", targets)
	}
	if got := resolver.queries; !reflect.DeepEqual(got, []string{"mx-a.example.test", "mx-b.example.test", "mx-later.example.test"}) && !reflect.DeepEqual(got, []string{"mx-b.example.test", "mx-a.example.test", "mx-later.example.test"}) {
		t.Fatalf("address fallback queries = %#v", got)
	}
}

func TestResolveSMTPRouteUsesImplicitMXWhenNoMXExists(t *testing.T) {
	resolver := &fakeSMTPResolver{addresses: map[string][]net.IPAddr{"example.test": {{IP: net.ParseIP("192.0.2.30")}}}, cnames: map[string]string{}}
	targets, err := resolveSMTPRoute(context.Background(), resolver, "example.test.")
	if err != nil {
		t.Fatalf("resolve implicit MX: %v", err)
	}
	if len(targets) != 1 || targets[0].Host != "example.test" || targets[0].Preference != 0 || !targets[0].Address.IP.Equal(net.ParseIP("192.0.2.30")) {
		t.Fatalf("implicit MX targets = %#v", targets)
	}
}

func TestResolveSMTPRouteUsesImplicitMXAfterNoMXResponse(t *testing.T) {
	resolver := &fakeSMTPResolver{
		mxErr:     &net.DNSError{Err: "no such host", Name: "example.test", IsNotFound: true},
		addresses: map[string][]net.IPAddr{"example.test": {{IP: net.ParseIP("192.0.2.31")}}},
		cnames:    map[string]string{},
	}
	if _, err := resolveSMTPRoute(context.Background(), resolver, "example.test"); err != nil {
		t.Fatalf("resolve implicit MX after NODATA: %v", err)
	}
}

func TestResolveSMTPRouteRejectsNullMXAndMalformedNullMX(t *testing.T) {
	for _, test := range []struct {
		name string
		mx   []*net.MX
		want error
	}{
		{name: "null MX", mx: []*net.MX{{Host: ".", Pref: 0}}, want: ErrSMTPNullMX},
		{name: "mixed null MX", mx: []*net.MX{{Host: ".", Pref: 0}, {Host: "mx.example.test.", Pref: 10}}, want: ErrSMTPInvalidMX},
		{name: "wrong null MX preference", mx: []*net.MX{{Host: ".", Pref: 10}}, want: ErrSMTPInvalidMX},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver := &fakeSMTPResolver{mx: test.mx, addresses: map[string][]net.IPAddr{"example.test": {{IP: net.ParseIP("192.0.2.40")}}}, cnames: map[string]string{}}
			_, err := resolveSMTPRoute(context.Background(), resolver, "example.test")
			if !errors.Is(err, test.want) {
				t.Fatalf("resolve SMTP route error = %v, want %v", err, test.want)
			}
			if len(resolver.queries) != 0 {
				t.Fatalf("Null MX unexpectedly triggered address lookups: %#v", resolver.queries)
			}
		})
	}
}

func TestResolveSMTPRouteDoesNotFallBackOnTemporaryMXFailure(t *testing.T) {
	resolver := &fakeSMTPResolver{
		mxErr:     errors.New("resolver unavailable"),
		addresses: map[string][]net.IPAddr{"example.test": {{IP: net.ParseIP("192.0.2.50")}}},
		cnames:    map[string]string{},
	}
	if _, err := resolveSMTPRoute(context.Background(), resolver, "example.test"); err == nil {
		t.Fatal("temporary MX lookup failure incorrectly fell back to implicit MX")
	}
	if len(resolver.queries) != 0 {
		t.Fatalf("temporary MX lookup failure triggered address fallback: %#v", resolver.queries)
	}
}

func TestResolveSMTPRouteSkipsMXAliasAndTriesNextPreference(t *testing.T) {
	resolver := &fakeSMTPResolver{
		mx:        []*net.MX{{Host: "alias.example.test.", Pref: 10}, {Host: "valid.example.test.", Pref: 20}},
		addresses: map[string][]net.IPAddr{"valid.example.test": {{IP: net.ParseIP("192.0.2.60")}}},
		cnames:    map[string]string{"alias.example.test": "canonical.example.test."},
	}
	targets, err := resolveSMTPRoute(context.Background(), resolver, "example.test")
	if err != nil {
		t.Fatalf("resolve route with MX alias: %v", err)
	}
	if len(targets) != 1 || targets[0].Host != "valid.example.test" {
		t.Fatalf("MX alias was used or valid fallback was missed: %#v", targets)
	}
}

func TestResolveSMTPRouteSupportsIPv4AndIPv6AddressLiterals(t *testing.T) {
	for _, test := range []struct {
		name   string
		input  string
		wanted string
	}{
		{name: "IPv4", input: "[192.0.2.70]", wanted: "192.0.2.70"},
		{name: "IPv6", input: "[IPv6:2001:db8::70]", wanted: "2001:db8::70"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver := &fakeSMTPResolver{}
			targets, err := resolveSMTPRoute(context.Background(), resolver, test.input)
			if err != nil {
				t.Fatalf("resolve address literal: %v", err)
			}
			if len(targets) != 1 || targets[0].Address.IP.String() != test.wanted || targets[0].Host != test.wanted {
				t.Fatalf("address literal route = %#v", targets)
			}
			if len(resolver.queries) != 0 {
				t.Fatalf("address literal unexpectedly queried DNS: %#v", resolver.queries)
			}
		})
	}
}

func TestResolveSMTPRouteRejectsMalformedAddressLiterals(t *testing.T) {
	for _, input := range []string{"[192.0.2.1", "192.0.2.1]", "[IPv6:192.0.2.1]", "[IPv6:not-an-ip]", "[future:opaque]"} {
		t.Run(input, func(t *testing.T) {
			if _, err := resolveSMTPRoute(context.Background(), &fakeSMTPResolver{}, input); err == nil {
				t.Fatalf("resolveSMTPRoute(%q) unexpectedly succeeded", input)
			}
		})
	}
}

func TestResolveSMTPRouteNormalizesInternationalizedDomain(t *testing.T) {
	resolver := &fakeSMTPResolver{addresses: map[string][]net.IPAddr{"xn--bcher-kva.example": {{IP: net.ParseIP("192.0.2.80")}}}, cnames: map[string]string{}}
	targets, err := resolveSMTPRoute(context.Background(), resolver, "bücher.example")
	if err != nil {
		t.Fatalf("resolve internationalized recipient domain: %v", err)
	}
	if len(targets) != 1 || targets[0].Host != "xn--bcher-kva.example" {
		t.Fatalf("internationalized domain route = %#v", targets)
	}
}

func TestResolveSMTPRouteFollowsRecipientDomainAliasBeforeMXLookup(t *testing.T) {
	resolver := &fakeSMTPResolver{
		mxByDomain: map[string][]*net.MX{"canonical.example.test": {{Host: "mx.example.test.", Pref: 10}}},
		addresses:  map[string][]net.IPAddr{"mx.example.test": {{IP: net.ParseIP("192.0.2.90")}}},
		cnames:     map[string]string{"alias.example.test": "canonical.example.test."},
	}
	targets, err := resolveSMTPRoute(context.Background(), resolver, "alias.example.test")
	if err != nil {
		t.Fatalf("resolve recipient alias route: %v", err)
	}
	if !reflect.DeepEqual(resolver.mxQueries, []string{"canonical.example.test"}) {
		t.Fatalf("MX lookup names = %#v", resolver.mxQueries)
	}
	if len(targets) != 1 || targets[0].Host != "mx.example.test" {
		t.Fatalf("recipient alias MX route = %#v", targets)
	}
}

func TestResolveSMTPRouteUsesCanonicalNameForImplicitMX(t *testing.T) {
	resolver := &fakeSMTPResolver{
		addresses: map[string][]net.IPAddr{"canonical.example.test": {{IP: net.ParseIP("192.0.2.91")}}},
		cnames:    map[string]string{"alias.example.test": "canonical.example.test."},
	}
	targets, err := resolveSMTPRoute(context.Background(), resolver, "alias.example.test")
	if err != nil {
		t.Fatalf("resolve implicit MX through alias: %v", err)
	}
	if len(targets) != 1 || targets[0].Host != "canonical.example.test" {
		t.Fatalf("canonical implicit MX route = %#v", targets)
	}
}
