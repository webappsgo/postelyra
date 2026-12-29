package blocklist

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	BuiltinID   = "firehol_level1"
	BuiltinURL  = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	maxAge      = 72 * time.Hour
	updateEvery = time.Hour
	maxBodySize = 64 << 20
)

type Source struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"`
	URL         string    `json:"url"`
	Format      string    `json:"format"`
	Enabled     bool      `json:"enabled"`
	RuleCount   int       `json:"rule_count"`
	LastUpdated time.Time `json:"last_updated,omitempty"`
	LastError   string    `json:"last_error"`
	FileSize    int64     `json:"file_size"`
	Status      string    `json:"status"`
}

type Stats struct {
	TotalRules   int      `json:"total_rules"`
	BlockedToday int64    `json:"blocked_today"`
	Sources      []Source `json:"sources"`
}

type CheckResult struct {
	IP           string   `json:"ip"`
	Blocked      bool     `json:"blocked"`
	MatchedLists []string `json:"matched_lists"`
	MatchedRange string   `json:"matched_range,omitempty"`
}

type UpdateResult struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	RuleCount int    `json:"rule_count"`
	ErrorCode string `json:"error_code,omitempty"`
	Message   string `json:"message,omitempty"`
}

type ipNode struct {
	child   [2]*ipNode
	sources map[string]struct{}
	prefix  netip.Prefix
}

type rules struct {
	ipRoot    [2]*ipNode
	domains   map[string]map[string]struct{}
	wildcards map[string]map[string]struct{}
	count     int
}

type sourceState struct {
	config      config.BlocklistSourceConfig
	info        Source
	rules       *rules
	lastAttempt time.Time
}

type Manager struct {
	mu       sync.RWMutex
	updateMu sync.Mutex
	dir      string
	config   config.BlocklistConfig
	trusted  []netip.Prefix
	sources  map[string]*sourceState
	retained map[string]*sourceState
	root     [2]*ipNode
	domains  map[string]map[string]struct{}
	wildcard map[string]map[string]struct{}
	blocked  map[int64]int64
}

func NewManager(dataDirectory string, settings config.BlocklistConfig, trusted []string) (*Manager, error) {
	if err := config.ValidateBlocklistConfig(settings); err != nil {
		return nil, err
	}
	directory := filepath.Join(dataDirectory, "security", "blocklists")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return nil, err
	}
	manager := &Manager{dir: directory, config: settings, sources: make(map[string]*sourceState), retained: make(map[string]*sourceState), domains: make(map[string]map[string]struct{}), wildcard: make(map[string]map[string]struct{}), blocked: make(map[int64]int64)}
	for _, value := range trusted {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err == nil {
			manager.trusted = append(manager.trusted, prefix.Masked())
		} else if address, addrErr := netip.ParseAddr(strings.TrimSpace(value)); addrErr == nil {
			manager.trusted = append(manager.trusted, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	manager.addSource(config.BlocklistSourceConfig{ID: BuiltinID, Type: "ip", URL: BuiltinURL, Format: "plain", Enabled: true})
	for _, source := range settings.ExtraSources {
		manager.addSource(source)
	}
	manager.loadRetainedSources()
	for _, source := range manager.sources {
		manager.loadSource(source)
	}
	manager.rebuildLocked()
	return manager, nil
}

func (m *Manager) addSource(source config.BlocklistSourceConfig) {
	if source.Format == "" {
		source.Format = "auto"
	}
	state := &sourceState{config: source, info: Source{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: source.Enabled, Status: "degraded"}}
	m.sources[source.ID] = state
}

func (m *Manager) UpdateConfig(settings config.BlocklistConfig, trusted []string) error {
	if err := config.ValidateBlocklistConfig(settings); err != nil {
		return err
	}
	trustedPrefixes := parseTrusted(trusted)
	newSources := map[string]*sourceState{BuiltinID: {config: config.BlocklistSourceConfig{ID: BuiltinID, Type: "ip", URL: BuiltinURL, Format: "plain", Enabled: true}, info: Source{ID: BuiltinID, Type: "ip", URL: BuiltinURL, Format: "plain", Enabled: true, Status: "degraded"}}}
	for _, source := range settings.ExtraSources {
		newSources[source.ID] = &sourceState{config: source, info: Source{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: source.Enabled, Status: "degraded"}}
	}
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	m.mu.RLock()
	for name, replacement := range newSources {
		if old := m.sources[name]; old != nil {
			replacement.lastAttempt = old.lastAttempt
			if old.config.Type == replacement.config.Type && old.config.Format == replacement.config.Format && samePrefixes(m.trusted, trustedPrefixes) {
				replacement.rules = old.rules
				replacement.info.RuleCount, replacement.info.LastUpdated, replacement.info.LastError, replacement.info.FileSize, replacement.info.Status = old.info.RuleCount, old.info.LastUpdated, old.info.LastError, old.info.FileSize, old.info.Status
				continue
			}
		}
		data, err := os.ReadFile(filepath.Join(m.dir, name+".txt"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			m.mu.RUnlock()
			return err
		}
		parsed, _, err := parse(data, replacement.config, trustedPrefixes)
		if err != nil {
			m.mu.RUnlock()
			return fmt.Errorf("cached source %s does not match its new type or format", name)
		}
		replacement.rules, replacement.info.RuleCount, replacement.info.FileSize = parsed, parsed.count, int64(len(data))
		updated, timestampErr := readLastUpdated(filepath.Join(m.dir, name+".last_updated"))
		replacement.info.LastUpdated = updated
		replacement.lastAttempt = replacement.info.LastUpdated
		replacement.info.Status = "ok"
		if timestampErr != nil || replacement.info.LastUpdated.IsZero() || time.Since(replacement.info.LastUpdated) > maxAge {
			replacement.info.Status = "degraded"
			if timestampErr != nil {
				replacement.info.LastError = "cached update timestamp is unavailable"
			}
		}
	}
	retained := make(map[string]*sourceState)
	for name, old := range m.sources {
		if _, remains := newSources[name]; remains || name == BuiltinID || old.rules == nil || old.info.LastUpdated.IsZero() || time.Since(old.info.LastUpdated) > maxAge {
			continue
		}
		retained[name] = old
	}
	for name, old := range m.retained {
		if _, remains := newSources[name]; remains || old.rules == nil || old.info.LastUpdated.IsZero() || time.Since(old.info.LastUpdated) > maxAge {
			continue
		}
		retained[name] = old
	}
	m.mu.RUnlock()
	m.mu.Lock()
	m.config, m.sources, m.retained = settings, newSources, retained
	m.trusted = trustedPrefixes
	m.rebuildLocked()
	m.mu.Unlock()
	return nil
}

func samePrefixes(first, second []netip.Prefix) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}

func (m *Manager) ValidateConfig(settings config.BlocklistConfig) error {
	if err := config.ValidateBlocklistConfig(settings); err != nil {
		return err
	}
	m.mu.RLock()
	trusted := append([]netip.Prefix(nil), m.trusted...)
	m.mu.RUnlock()
	for _, source := range settings.ExtraSources {
		data, err := os.ReadFile(filepath.Join(m.dir, source.ID+".txt"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if _, _, err := parse(data, source, trusted); err != nil {
			return fmt.Errorf("cached source %s does not match its new type or format", source.ID)
		}
	}
	return nil
}

func (m *Manager) ValidateSourceURL(ctx context.Context, rawURL string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("source URL must be HTTPS without credentials or a fragment")
	}
	host := parsed.Hostname()
	addresses := make([]netip.Addr, 0, 2)
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		addresses = append(addresses, address)
	} else {
		ascii, idnaErr := idna.Lookup.ToASCII(host)
		if idnaErr != nil {
			return errors.New("source hostname is invalid")
		}
		resolved, resolveErr := net.DefaultResolver.LookupNetIP(ctx, "ip", ascii)
		if resolveErr != nil || len(resolved) == 0 {
			return errors.New("source hostname could not be resolved")
		}
		addresses = resolved
	}
	m.mu.RLock()
	trusted := append([]netip.Prefix(nil), m.trusted...)
	m.mu.RUnlock()
	for _, address := range addresses {
		if !isPublicAddress(address) || addressOverlapsTrusted(address, trusted) {
			return errors.New("source resolves to a non-public destination")
		}
	}
	return nil
}

func parseTrusted(values []string) []netip.Prefix {
	var result []netip.Prefix
	for _, value := range values {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(value)); err == nil {
			result = append(result, prefix.Masked())
		} else if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
			result = append(result, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	return result
}

func (m *Manager) loadSource(state *sourceState) {
	path := filepath.Join(m.dir, state.config.ID+".txt")
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	parsed, skipped, err := parse(data, state.config, m.trusted)
	if err != nil || parsed.count == 0 {
		state.info.Status = "degraded"
		return
	}
	state.rules, state.info.RuleCount = parsed, parsed.count
	state.info.FileSize = int64(len(data))
	updated, timestampErr := readLastUpdated(filepath.Join(m.dir, state.config.ID+".last_updated"))
	state.info.LastUpdated = updated
	state.lastAttempt = state.info.LastUpdated
	if timestampErr != nil || state.info.LastUpdated.IsZero() || time.Since(state.info.LastUpdated) > maxAge {
		state.info.Status = "degraded"
		if timestampErr != nil {
			state.info.LastError = "cached update timestamp is unavailable"
		}
	} else {
		state.info.Status = "ok"
	}
	_ = skipped
	m.rebuildLocked()
}

func (m *Manager) loadRetainedSources() {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".meta") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".meta")
		if name == BuiltinID || m.sources[name] != nil {
			continue
		}
		metadata, err := os.ReadFile(filepath.Join(m.dir, entry.Name()))
		if err != nil {
			continue
		}
		var source config.BlocklistSourceConfig
		if json.Unmarshal(metadata, &source) != nil || source.ID != name || config.ValidateBlocklistSource(source) != nil {
			continue
		}
		lastUpdated, err := readLastUpdated(filepath.Join(m.dir, name+".last_updated"))
		if err != nil || lastUpdated.IsZero() || time.Since(lastUpdated) > maxAge {
			continue
		}
		state := &sourceState{config: source, info: Source{ID: name, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: true, LastUpdated: lastUpdated, Status: "ok"}}
		m.loadSource(state)
		if state.rules != nil {
			m.retained[name] = state
		}
	}
}

func readLastUpdated(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
}

func (m *Manager) rebuildLocked() {
	m.root = [2]*ipNode{}
	m.domains, m.wildcard = make(map[string]map[string]struct{}), make(map[string]map[string]struct{})
	for _, state := range m.sources {
		if !m.config.Enabled || !state.config.Enabled || state.rules == nil {
			continue
		}
		mergeRules(&m.root, m.domains, m.wildcard, state.rules, state.config.ID)
	}
	for _, state := range m.retained {
		if !state.config.Enabled || state.rules == nil || state.info.LastUpdated.IsZero() || time.Since(state.info.LastUpdated) > maxAge {
			continue
		}
		mergeRules(&m.root, m.domains, m.wildcard, state.rules, state.config.ID)
	}
}

func (m *Manager) SetEnabled(enabled bool) {
	m.mu.Lock()
	m.config.Enabled = enabled
	m.rebuildLocked()
	m.mu.Unlock()
}

func (m *Manager) Enabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config.Enabled
}

func (m *Manager) Sources() []Source {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.config.Enabled {
		return nil
	}
	result := make([]Source, 0, len(m.sources))
	for _, state := range m.sources {
		item := state.info
		item.Enabled = state.config.Enabled
		if item.LastUpdated.IsZero() || time.Since(item.LastUpdated) > maxAge {
			item.Status = "degraded"
		}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ID == BuiltinID && result[j].ID != BuiltinID {
			return true
		}
		if result[j].ID == BuiltinID && result[i].ID != BuiltinID {
			return false
		}
		return result[i].ID < result[j].ID
	})
	return result
}

func (m *Manager) HealthChecks() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.config.Enabled {
		return nil
	}
	checks := make(map[string]string, len(m.sources))
	for name, state := range m.sources {
		if name != BuiltinID && !state.config.Enabled {
			continue
		}
		status := "ok"
		if state.rules == nil || state.info.LastUpdated.IsZero() || time.Since(state.info.LastUpdated) > maxAge || state.info.LastError != "" {
			status = "degraded"
		}
		checks["blocklist_"+name] = status
	}
	return checks
}

func (m *Manager) Config() config.BlocklistConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	copy := m.config
	copy.ExtraSources = append([]config.BlocklistSourceConfig(nil), m.config.ExtraSources...)
	return copy
}

func (m *Manager) Stats() Stats {
	sources := m.Sources()
	total := 0
	for _, source := range sources {
		total += source.RuleCount
	}
	m.mu.Lock()
	cutoff := time.Now().Add(-24*time.Hour).Unix() / 60
	var count int64
	for minute, entries := range m.blocked {
		if minute < cutoff {
			delete(m.blocked, minute)
			continue
		}
		count += entries
	}
	m.mu.Unlock()
	return Stats{TotalRules: total, BlockedToday: count, Sources: sources}
}

func (m *Manager) RecordBlocked() {
	m.mu.Lock()
	minute := time.Now().UTC().Unix() / 60
	if m.blocked == nil {
		m.blocked = make(map[int64]int64)
	}
	m.blocked[minute]++
	cutoff := time.Now().Add(-24*time.Hour).Unix() / 60
	for bucket := range m.blocked {
		if bucket < cutoff {
			delete(m.blocked, bucket)
		}
	}
	m.mu.Unlock()
}

func (m *Manager) CheckIP(value string) (CheckResult, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return CheckResult{}, errors.New("invalid IP address")
	}
	address = address.Unmap()
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := CheckResult{IP: address.String()}
	matched := make(map[string]struct{})
	var matchedRange netip.Prefix
	root := m.root[0]
	if address.Is6() {
		root = m.root[1]
	}
	for node, depth := root, 0; node != nil; depth++ {
		if len(node.sources) > 0 {
			for source := range node.sources {
				if state := m.retained[source]; state != nil && (state.info.LastUpdated.IsZero() || time.Since(state.info.LastUpdated) > maxAge) {
					continue
				}
				matched[source] = struct{}{}
			}
			if node.prefix.Bits() > matchedRange.Bits() || !matchedRange.IsValid() {
				matchedRange = node.prefix
			}
		}
		if depth >= address.BitLen() {
			break
		}
		bit := int((address.As16()[depth/8] >> (7 - uint(depth%8))) & 1)
		if address.Is4() {
			v4 := address.As4()
			bit = int((v4[depth/8] >> (7 - uint(depth%8))) & 1)
		}
		node = node.child[bit]
	}
	for source := range matched {
		result.MatchedLists = append(result.MatchedLists, source)
	}
	sort.Strings(result.MatchedLists)
	result.Blocked = len(result.MatchedLists) > 0
	if matchedRange.IsValid() {
		result.MatchedRange = matchedRange.String()
	}
	return result, nil
}

func (m *Manager) CheckDomains(targets []string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	matched := make(map[string]struct{})
	for _, raw := range targets {
		host, ok := normalizeTargetHost(raw)
		if !ok {
			continue
		}
		if sources := m.domains[host]; sources != nil {
			for source := range sources {
				if m.retained[source] == nil || (!m.retained[source].info.LastUpdated.IsZero() && time.Since(m.retained[source].info.LastUpdated) <= maxAge) {
					matched[source] = struct{}{}
				}
			}
		}
		for suffix, sources := range m.wildcard {
			if strings.HasSuffix(host, "."+suffix) {
				for source := range sources {
					if m.retained[source] == nil || (!m.retained[source].info.LastUpdated.IsZero() && time.Since(m.retained[source].info.LastUpdated) <= maxAge) {
						matched[source] = struct{}{}
					}
				}
			}
		}
	}
	result := make([]string, 0, len(matched))
	for source := range matched {
		result = append(result, source)
	}
	sort.Strings(result)
	return result
}

func (m *Manager) UpdateAll(ctx context.Context, force bool) []UpdateResult {
	m.mu.RLock()
	if !m.config.Enabled {
		m.mu.RUnlock()
		return nil
	}
	names := make([]string, 0, len(m.sources))
	for name, state := range m.sources {
		if state.config.Enabled {
			names = append(names, name)
		}
	}
	m.mu.RUnlock()
	sort.Strings(names)
	results := make([]UpdateResult, 0, len(names))
	for _, name := range names {
		results = append(results, m.Update(ctx, name, force))
	}
	return results
}

func (m *Manager) Update(ctx context.Context, name string, force bool) UpdateResult {
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	m.mu.RLock()
	state := m.sources[name]
	if state == nil {
		m.mu.RUnlock()
		return UpdateResult{ID: name, Status: "error", ErrorCode: "not_found", Message: "Blocklist source not found."}
	}
	if !m.config.Enabled {
		m.mu.RUnlock()
		return UpdateResult{ID: name, Status: "skipped", Message: "Blocklist enforcement is disabled."}
	}
	if !state.config.Enabled && name != BuiltinID {
		m.mu.RUnlock()
		return UpdateResult{ID: name, Status: "skipped", Message: "Source is disabled."}
	}
	if !force && !state.lastAttempt.IsZero() && time.Since(state.lastAttempt) < updateEvery {
		m.mu.RUnlock()
		return UpdateResult{ID: name, Status: "error", ErrorCode: "throttled", Message: "The source update interval has not elapsed."}
	}
	settings, trusted := state.config, append([]netip.Prefix(nil), m.trusted...)
	m.mu.RUnlock()
	m.mu.Lock()
	if current := m.sources[name]; current != nil {
		current.lastAttempt = time.Now()
	}
	m.mu.Unlock()
	started := time.Now()
	data, err := download(ctx, settings.URL, trusted)
	if err != nil {
		return m.failUpdate(name, "fetch_failed", "The source could not be downloaded.")
	}
	parsed, skipped, err := parse(data, settings, trusted)
	if err != nil || parsed.count == 0 {
		return m.failUpdate(name, "invalid_data", "The source contained no valid entries.")
	}
	if err := m.replaceFiles(name, data, time.Now().UTC()); err != nil {
		return m.failUpdate(name, "persistence_failed", "The source could not be saved.")
	}
	m.mu.Lock()
	if current := m.sources[name]; current != nil {
		current.rules = parsed
		current.info.RuleCount, current.info.FileSize = parsed.count, int64(len(data))
		current.info.LastUpdated, current.info.LastError, current.info.Status = time.Now().UTC(), "", "ok"
		m.rebuildLocked()
	}
	m.mu.Unlock()
	_ = skipped
	return UpdateResult{ID: name, Status: "updated", RuleCount: parsed.count, Message: fmt.Sprintf("Updated in %s.", time.Since(started).Round(time.Millisecond))}
}

func (m *Manager) failUpdate(name, code, message string) UpdateResult {
	m.mu.Lock()
	if state := m.sources[name]; state != nil {
		state.info.LastError, state.info.Status = message, "degraded"
	}
	m.mu.Unlock()
	return UpdateResult{ID: name, Status: "error", ErrorCode: code, Message: message}
}

func (m *Manager) replaceFiles(name string, data []byte, updated time.Time) error {
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return err
	}
	rawPath := filepath.Join(m.dir, name+".txt")
	timePath := filepath.Join(m.dir, name+".last_updated")
	metaPath := filepath.Join(m.dir, name+".meta")
	old, oldErr := os.ReadFile(rawPath)
	if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
		return oldErr
	}
	if err := atomicWrite(rawPath, data, 0600); err != nil {
		return err
	}
	if err := atomicWrite(timePath, []byte(updated.Format(time.RFC3339Nano)), 0600); err != nil {
		return errors.Join(err, restoreBlocklistFile(rawPath, old, oldErr))
	}
	m.mu.RLock()
	state := m.sources[name]
	var metadata []byte
	var err error
	if state != nil {
		metadata, err = json.Marshal(state.config)
	}
	m.mu.RUnlock()
	if err != nil {
		return err
	}
	if len(metadata) > 0 {
		if err := atomicWrite(metaPath, metadata, 0600); err != nil {
			return errors.Join(err, restoreBlocklistFile(rawPath, old, oldErr))
		}
	}
	return nil
}

func restoreBlocklistFile(path string, old []byte, oldErr error) error {
	if oldErr == nil {
		return atomicWrite(path, old, 0600)
	}
	if !errors.Is(oldErr, os.ErrNotExist) {
		return oldErr
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".blocklist-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer common.RemoveOnReturn(temporary, "remove temporary blocklist file")
	closed := false
	defer func() {
		if !closed {
			common.CloseOnReturn(file, "close temporary blocklist file")
		}
	}()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	closed = true
	return os.Rename(temporary, path)
}

func parse(data []byte, source config.BlocklistSourceConfig, trusted []netip.Prefix) (*rules, int, error) {
	result := &rules{domains: make(map[string]map[string]struct{}), wildcards: make(map[string]map[string]struct{})}
	seen := make(map[string]struct{})
	skipped := 0
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if index := strings.IndexByte(line, ';'); index >= 0 {
			line = strings.TrimSpace(line[:index])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		entry := fields[0]
		if source.Type == "ip" {
			prefix, err := parsePrefix(entry)
			if err != nil || overlapsExcluded(prefix, trusted) {
				skipped++
				continue
			}
			key := prefix.String()
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			insertRule(&result.ipRoot, prefix, source.ID)
			result.count++
			continue
		}
		domain, wildcard, ok := normalizeBlockDomain(entry)
		if !ok || (wildcard && isPublicSuffix(domain)) {
			skipped++
			continue
		}
		key := domain
		if wildcard {
			key = "*." + domain
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		set := result.domains
		if wildcard {
			set = result.wildcards
		}
		if set[domain] == nil {
			set[domain] = make(map[string]struct{})
		}
		set[domain][source.ID] = struct{}{}
		result.count++
	}
	if err := scanner.Err(); err != nil {
		return nil, skipped, err
	}
	if result.count == 0 {
		return nil, skipped, errors.New("blocklist contains no usable entries")
	}
	return result, skipped, nil
}

func parsePrefix(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, errors.New("invalid IPv4-mapped prefix")
			}
			return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked(), nil
		}
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func overlapsExcluded(prefix netip.Prefix, trusted []netip.Prefix) bool {
	blocked := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"), netip.MustParsePrefix("2001:db8::/32"),
	}
	for _, item := range append(blocked, trusted...) {
		if prefixesOverlap(prefix, item) {
			return true
		}
	}
	return false
}

func prefixesOverlap(first, second netip.Prefix) bool {
	if first.Addr().Is4() != second.Addr().Is4() {
		return false
	}
	return first.Contains(second.Addr()) || second.Contains(first.Addr())
}

func insertRule(roots *[2]*ipNode, prefix netip.Prefix, source string) {
	address := prefix.Addr()
	index := 0
	if address.Is6() {
		index = 1
	} else {
		address = address.Unmap()
	}
	if roots[index] == nil {
		roots[index] = &ipNode{}
	}
	node := roots[index]
	for depth := 0; depth < prefix.Bits(); depth++ {
		var bit int
		if address.Is4() {
			bits := address.As4()
			bit = int((bits[depth/8] >> (7 - uint(depth%8))) & 1)
		} else {
			bits := address.As16()
			bit = int((bits[depth/8] >> (7 - uint(depth%8))) & 1)
		}
		if node.child[bit] == nil {
			node.child[bit] = &ipNode{}
		}
		node = node.child[bit]
	}
	if node.sources == nil {
		node.sources = make(map[string]struct{})
	}
	node.sources[source] = struct{}{}
	node.prefix = prefix.Masked()
}

func mergeRules(roots *[2]*ipNode, exact, wild map[string]map[string]struct{}, sourceRules *rules, name string) {
	var walk func(*ipNode, int, netip.Prefix)
	walk = func(node *ipNode, family int, prefix netip.Prefix) {
		if node == nil {
			return
		}
		if len(node.sources) > 0 {
			insertRule(roots, node.prefix, name)
		}
		if family == 0 {
			walk(node.child[0], family, prefix)
			walk(node.child[1], family, prefix)
		} else {
			walk(node.child[0], family, prefix)
			walk(node.child[1], family, prefix)
		}
	}
	walk(sourceRules.ipRoot[0], 0, netip.Prefix{})
	walk(sourceRules.ipRoot[1], 1, netip.Prefix{})
	for domain := range sourceRules.domains {
		if exact[domain] == nil {
			exact[domain] = make(map[string]struct{})
		}
		exact[domain][name] = struct{}{}
	}
	for domain := range sourceRules.wildcards {
		if wild[domain] == nil {
			wild[domain] = make(map[string]struct{})
		}
		wild[domain][name] = struct{}{}
	}
}

func normalizeBlockDomain(value string) (string, bool, bool) {
	value = strings.TrimSpace(strings.ToLower(value))
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = strings.TrimPrefix(value, "*.")
	}
	value = strings.TrimSuffix(value, ".")
	if value == "" || strings.ContainsAny(value, ":/@?#[]") {
		return "", false, false
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", false, false
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if net.ParseIP(ascii) != nil || len(ascii) > 253 || !strings.Contains(ascii, ".") {
		return "", false, false
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false, false
		}
	}
	return ascii, wildcard, true
}

func isPublicSuffix(domain string) bool {
	suffix, _ := publicsuffix.PublicSuffix(domain)
	return strings.EqualFold(domain, suffix)
}

func normalizeTargetHost(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
		value = parsed.Hostname()
	} else if at := strings.LastIndex(value, "@"); at > 0 && !strings.ContainsAny(value, " \t\r\n") {
		value = value[at+1:]
	} else if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil && address.IsValid() {
		return "", false
	}
	domain, wildcard, ok := normalizeBlockDomain(value)
	return domain, ok && !wildcard
}

func download(ctx context.Context, rawURL string, trusted []netip.Prefix) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	current, err := url.Parse(rawURL)
	if err != nil || current.Scheme != "https" || current.User != nil || current.Fragment != "" || current.Hostname() == "" {
		return nil, errors.New("invalid source URL")
	}
	for redirects := 0; redirects <= 5; redirects++ {
		data, status, location, err := downloadOnce(ctx, current, trusted)
		if err != nil {
			return nil, err
		}
		if status >= 300 && status < 400 {
			if redirects == 5 {
				return nil, errors.New("source exceeded the redirect limit")
			}
			reference, parseErr := url.Parse(location)
			if parseErr != nil || location == "" {
				return nil, errors.New("source returned an invalid redirect")
			}
			current = current.ResolveReference(reference)
			if current.Scheme != "https" || current.User != nil || current.Fragment != "" || current.Hostname() == "" {
				return nil, errors.New("source redirect is not an allowed HTTPS URL")
			}
			continue
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("source returned HTTP %d", status)
		}
		return data, nil
	}
	return nil, errors.New("source exceeded the redirect limit")
}

func downloadOnce(ctx context.Context, parsed *url.URL, trusted []netip.Prefix) ([]byte, int, string, error) {
	if parsed.Scheme != "https" || parsed.User != nil || parsed.Fragment != "" || parsed.Hostname() == "" {
		return nil, 0, "", errors.New("invalid source URL")
	}
	host, err := idna.Lookup.ToASCII(parsed.Hostname())
	var addresses []netip.Addr
	if address, parseErr := netip.ParseAddr(parsed.Hostname()); parseErr == nil {
		addresses, host = []netip.Addr{address}, address.String()
	} else if err != nil {
		return nil, 0, "", errors.New("invalid source host")
	} else {
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	if err != nil || len(addresses) == 0 {
		return nil, 0, "", errors.New("source DNS lookup failed")
	}
	for _, address := range addresses {
		if !isPublicAddress(address) || addressOverlapsTrusted(address, trusted) {
			return nil, 0, "", errors.New("source resolves to a non-public destination")
		}
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	requestURL := *parsed
	requestURL.Host = net.JoinHostPort(host, port)
	first := addresses[0].Unmap()
	transport := &http.Transport{Proxy: nil, DisableCompression: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 60 * time.Second, DialContext: func(dialContext context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(dialContext, network, net.JoinHostPort(first.String(), port))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return nil, 0, "", err
	}
	request.Header.Set("Accept-Encoding", "gzip")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, "", err
	}
	defer common.CloseOnReturn(response.Body, "close blocklist response body")
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, response.StatusCode, response.Header.Get("Location"), nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, response.StatusCode, "", nil
	}
	var reader io.Reader = response.Body
	if strings.EqualFold(response.Header.Get("Content-Encoding"), "gzip") || strings.HasSuffix(strings.ToLower(requestURL.Path), ".gz") {
		compressed, gzipErr := gzip.NewReader(response.Body)
		if gzipErr != nil {
			return nil, response.StatusCode, "", gzipErr
		}
		defer common.CloseOnReturn(compressed, "close compressed blocklist response")
		reader = compressed
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxBodySize+1))
	if err != nil {
		return nil, response.StatusCode, "", err
	}
	if len(data) > maxBodySize {
		return nil, response.StatusCode, "", errors.New("source exceeds maximum size")
	}
	return data, response.StatusCode, "", nil
}

func isPublicAddress(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	reserved := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32")}
	for _, prefix := range reserved {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func addressOverlapsTrusted(address netip.Addr, trusted []netip.Prefix) bool {
	for _, prefix := range trusted {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
