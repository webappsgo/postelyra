package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxMtaSTSPolicyBytes = 64 * 1024
const maxMtaSTSMaxAge = 31557600

type mtaSTSPolicy struct {
	ID        string
	Mode      string
	MX        []string
	MaxAge    time.Duration
	ExpiresAt time.Time
}

func (p mtaSTSPolicy) allowsMX(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, pattern := range p.MX {
		pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
		if strings.HasPrefix(pattern, "*.") {
			suffix := strings.TrimPrefix(pattern, "*.")
			prefix := strings.TrimSuffix(host, "."+suffix)
			if prefix != host && prefix != "" && !strings.Contains(prefix, ".") {
				return true
			}
			continue
		}
		if host == pattern {
			return true
		}
	}
	return false
}

type mtaSTSPolicyCache struct {
	mu      sync.RWMutex
	entries map[string]mtaSTSPolicy
}

func (c *mtaSTSPolicyCache) get(domain string, now time.Time) (mtaSTSPolicy, bool) {
	c.mu.RLock()
	policy, ok := c.entries[domain]
	c.mu.RUnlock()
	if !ok || !policy.ExpiresAt.After(now) {
		if ok {
			c.mu.Lock()
			if current, exists := c.entries[domain]; exists && !current.ExpiresAt.After(now) {
				delete(c.entries, domain)
			}
			c.mu.Unlock()
		}
		return mtaSTSPolicy{}, false
	}
	return policy, true
}

func (c *mtaSTSPolicyCache) put(domain string, policy mtaSTSPolicy) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]mtaSTSPolicy)
	}
	c.entries[domain] = policy
	c.mu.Unlock()
}

type mtaSTSPolicyLoader struct {
	cache     *mtaSTSPolicyCache
	lookupTXT func(context.Context, string) ([]string, error)
	fetch     func(context.Context, string) (mtaSTSPolicy, error)
	now       func() time.Time
}

func (s *Server) loadNativeMtaSTSPolicy(ctx context.Context, domain string) (*mtaSTSPolicy, error) {
	loader := mtaSTSPolicyLoader{
		cache:     &s.mtaSTSPolicies,
		lookupTXT: mtaSTSTXTLookup,
		fetch:     fetchMtaSTSPolicy,
		now:       time.Now,
	}
	return loader.load(ctx, domain)
}

func (l mtaSTSPolicyLoader) load(ctx context.Context, domain string) (*mtaSTSPolicy, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if !validNativeSMTPDomain(domain) || l.cache == nil || l.lookupTXT == nil || l.fetch == nil {
		return nil, errors.New("MTA-STS policy lookup is unavailable")
	}
	now := time.Now().UTC()
	if l.now != nil {
		now = l.now().UTC()
	}
	cached, hasCached := l.cache.get(domain, now)
	records, err := l.lookupTXT(ctx, "_mta-sts."+domain)
	if err != nil {
		if hasCached {
			return &cached, nil
		}
		return nil, fmt.Errorf("discover MTA-STS policy for %s: %w", domain, err)
	}
	if len(records) == 0 {
		if hasCached {
			return &cached, nil
		}
		return nil, nil
	}
	id, valid := mtaSTSPolicyID(records)
	if !valid {
		if hasCached {
			return &cached, nil
		}
		return nil, errors.New("MTA-STS discovery record is invalid")
	}
	if hasCached && cached.ID == id {
		return &cached, nil
	}
	policy, err := l.fetch(ctx, domain)
	if err != nil {
		if hasCached {
			return &cached, nil
		}
		return nil, fmt.Errorf("fetch MTA-STS policy for %s: %w", domain, err)
	}
	policy.ID = id
	policy.ExpiresAt = now.Add(policy.MaxAge)
	l.cache.put(domain, policy)
	return &policy, nil
}

func mtaSTSTXTLookup(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func mtaSTSPolicyID(records []string) (string, bool) {
	var result string
	for _, record := range records {
		fields := strings.Split(record, ";")
		if len(fields) < 2 || !strings.EqualFold(strings.TrimSpace(strings.SplitN(fields[0], "=", 2)[0]), "v") {
			continue
		}
		version := strings.SplitN(strings.TrimSpace(fields[0]), "=", 2)
		if len(version) != 2 || !strings.EqualFold(strings.TrimSpace(version[1]), "STSv1") {
			continue
		}
		id := ""
		for _, field := range fields[1:] {
			pair := strings.SplitN(strings.TrimSpace(field), "=", 2)
			if len(pair) == 2 && strings.EqualFold(strings.TrimSpace(pair[0]), "id") {
				id = strings.TrimSpace(pair[1])
				break
			}
		}
		if id == "" || len(id) > 32 || strings.ContainsAny(id, " \t\r\n\x00") || result != "" {
			return "", false
		}
		result = id
	}
	return result, result != ""
}

func fetchMtaSTSPolicy(ctx context.Context, domain string) (mtaSTSPolicy, error) {
	policyURL := (&url.URL{Scheme: "https", Host: "mta-sts." + domain, Path: "/.well-known/mta-sts.txt"}).String()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, policyURL, nil)
	if err != nil {
		return mtaSTSPolicy{}, err
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return mtaSTSPolicy{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return mtaSTSPolicy{}, fmt.Errorf("MTA-STS policy server returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxMtaSTSPolicyBytes+1))
	if err != nil {
		return mtaSTSPolicy{}, err
	}
	if len(body) > maxMtaSTSPolicyBytes {
		return mtaSTSPolicy{}, errors.New("MTA-STS policy exceeds the size limit")
	}
	return parseMtaSTSPolicy(string(body))
}

func parseMtaSTSPolicy(body string) (mtaSTSPolicy, error) {
	var policy mtaSTSPolicy
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(strings.NewReader(body))
	scanner.Buffer(make([]byte, 1024), 2048)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return mtaSTSPolicy{}, errors.New("MTA-STS policy line is invalid")
		}
		name := strings.ToLower(strings.TrimSpace(parts[0]))
		value := strings.TrimSpace(parts[1])
		if name == "mx" {
			if !validMtaSTSMXPattern(value) {
				return mtaSTSPolicy{}, errors.New("MTA-STS MX pattern is invalid")
			}
			policy.MX = append(policy.MX, strings.ToLower(value))
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		switch name {
		case "version":
			if value != "STSv1" {
				return mtaSTSPolicy{}, errors.New("MTA-STS policy version is unsupported")
			}
		case "mode":
			if value != "enforce" && value != "testing" && value != "none" {
				return mtaSTSPolicy{}, errors.New("MTA-STS policy mode is invalid")
			}
			policy.Mode = value
		case "max_age":
			seconds, parseErr := strconv.ParseInt(value, 10, 64)
			if parseErr != nil || seconds < 0 || seconds > maxMtaSTSMaxAge {
				return mtaSTSPolicy{}, errors.New("MTA-STS max_age is invalid")
			}
			policy.MaxAge = time.Duration(seconds) * time.Second
		default:
			continue
		}
	}
	if err := scanner.Err(); err != nil {
		return mtaSTSPolicy{}, err
	}
	if _, ok := seen["version"]; !ok || policy.Mode == "" {
		return mtaSTSPolicy{}, errors.New("MTA-STS policy is missing required fields")
	}
	if _, ok := seen["max_age"]; !ok || (policy.Mode != "none" && len(policy.MX) == 0) {
		return mtaSTSPolicy{}, errors.New("MTA-STS policy is missing required fields")
	}
	return policy, nil
}

func validMtaSTSMXPattern(pattern string) bool {
	pattern = strings.TrimSuffix(strings.TrimSpace(pattern), ".")
	pattern = strings.TrimPrefix(pattern, "*.")
	return validNativeSMTPDomain(pattern)
}
