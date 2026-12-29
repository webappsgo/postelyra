// Package geoip downloads and reads the ip-location-db datasets used as
// transient security signals. Lookup results must never replace authentication
// or authorization decisions.
package geoip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// Canonical database filenames and source URLs are fixed by AI.md PART 20.
const (
	ASNDatabase      = "origin-asn.mmdb"
	CountryDatabase  = "user-country.mmdb"
	CityIPv4Database = "dbip-city-ipv4.mmdb"
	CityIPv6Database = "dbip-city-ipv6.mmdb"
	ReleaseBaseURL   = "https://github.com/sapics/ip-location-db/releases/download/latest/"
	StaleAfter       = 21 * 24 * time.Hour
)

// ASNRecord matches the custom ip-location-db MMDB fields.
type ASNRecord struct {
	ASN uint32 `maxminddb:"autonomous_system_number"`
	Org string `maxminddb:"autonomous_system_organization"`
}

// CountryRecord contains the canonical country code supplied by the database.
type CountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

func (r CountryRecord) Code() string {
	return r.Country.ISOCode
}

// CityRecord matches the DB-IP city database fields.
type CityRecord struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Postcode    string  `maxminddb:"postcode"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Timezone    string  `maxminddb:"timezone"`
}

// Result contains transient location signals for the current request. Callers
// must not persist or log the resolved location with an account identity.
type Result struct {
	Country CountryRecord
	ASN     ASNRecord
	City    CityRecord
}

// Health reports the availability and freshness of the configured datasets.
type Health struct {
	Status      string                   `json:"status"`
	LastUpdated time.Time                `json:"last_updated,omitempty"`
	Missing     []string                 `json:"missing,omitempty"`
	Stale       bool                     `json:"stale"`
	Databases   map[string]DatasetHealth `json:"databases,omitempty"`
}

// DatasetHealth reports availability and freshness for one independently
// updated GeoIP database.
type DatasetHealth struct {
	Status      string    `json:"status"`
	LastUpdated time.Time `json:"last_updated,omitempty"`
	Missing     bool      `json:"missing"`
	Stale       bool      `json:"stale"`
}

// Manager owns the GeoIP data directory, update client, and open MMDB readers.
type Manager struct {
	dir            string
	client         *httpClient
	mu             sync.RWMutex
	readers        map[string]*maxminddb.Reader
	health         Health
	updateFailures map[string]bool
}

// New creates a manager rooted at {data_dir}/security/geoip.
func New(directory string) (*Manager, error) {
	directory = filepath.Clean(strings.TrimSpace(directory))
	if directory == "." || directory == "" {
		return nil, errors.New("GeoIP directory is required")
	}
	return &Manager{
		dir: directory, client: newHTTPClient(), readers: make(map[string]*maxminddb.Reader), updateFailures: make(map[string]bool),
		health: initialHealth(),
	}, nil
}

// Directory returns the fixed storage location selected at initialization.
func (m *Manager) Directory() string { return m.dir }

// SetHTTPClient replaces the app-owned outbound transport used for dataset downloads.
func (m *Manager) SetHTTPClient(client *http.Client) {
	if m == nil || client == nil {
		return
	}
	m.mu.Lock()
	m.client = &httpClient{client: client}
	m.mu.Unlock()
}

func (m *Manager) httpClientSnapshot() *httpClient {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.client
}

// Initialize opens available databases and downloads any missing or invalid
// database before serving GeoIP-dependent requests. Download failure is
// returned so startup can log it while continuing with fail-open behavior.
func (m *Manager) Initialize(ctx context.Context) error {
	if err := m.ensureDirectory(); err != nil {
		return err
	}
	missing := false
	for _, name := range databaseNames {
		reader, err := maxminddb.Open(filepath.Join(m.dir, name))
		if err != nil {
			missing = true
			break
		}
		if err := validateMetadata(name, reader.Metadata.DatabaseType); err != nil {
			_ = reader.Close()
			missing = true
			break
		}
		_ = reader.Close()
	}
	if missing {
		if err := m.Update(ctx); err != nil {
			return err
		}
	}
	return m.Open()
}

// Update downloads each canonical database, validates its MMDB type, and
// atomically replaces the current copy.
func (m *Manager) Update(ctx context.Context) error {
	if err := m.ensureDirectory(); err != nil {
		return err
	}
	var failures []error
	failedDatabases := make(map[string]bool)
	for _, name := range databaseNames {
		client := m.httpClientSnapshot()
		if client == nil {
			failures = append(failures, errors.New("GeoIP update client is unavailable"))
			failedDatabases[name] = true
			continue
		}
		data, err := client.download(ctx, ReleaseBaseURL+name, maxDatabaseBytes)
		if err != nil {
			failures = append(failures, fmt.Errorf("download GeoIP database %s: %w", name, err))
			failedDatabases[name] = true
			continue
		}
		if err := validateMMDB(name, data); err != nil {
			failures = append(failures, fmt.Errorf("validate GeoIP database %s: %w", name, err))
			failedDatabases[name] = true
			continue
		}
		if err := atomicReplace(m.dir, name, data); err != nil {
			failures = append(failures, fmt.Errorf("install GeoIP database %s: %w", name, err))
			failedDatabases[name] = true
			continue
		}
		now := time.Now().UTC()
		if err := atomicReplace(m.dir, markerName(name), []byte(now.Format(time.RFC3339Nano)+"\n")); err != nil {
			failures = append(failures, fmt.Errorf("record GeoIP %s update time: %w", databaseID(name), err))
			failedDatabases[name] = true
		}
	}
	m.mu.Lock()
	for _, name := range databaseNames {
		if failedDatabases[name] {
			m.updateFailures[name] = true
		} else {
			delete(m.updateFailures, name)
		}
	}
	m.mu.Unlock()
	if err := m.Open(); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// Open replaces all open readers with readers for the current dataset files.
// Missing or invalid files are left unavailable; this is fail-open for policy.
func (m *Manager) Open() error {
	opened := make(map[string]*maxminddb.Reader)
	var failures []error
	for _, name := range databaseNames {
		filename := filepath.Join(m.dir, name)
		info, err := os.Lstat(filename)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				failures = append(failures, fmt.Errorf("inspect %s: %w", name, err))
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			failures = append(failures, fmt.Errorf("%s is not a regular GeoIP database file", name))
			continue
		}
		reader, err := maxminddb.Open(filename)
		if err != nil {
			failures = append(failures, fmt.Errorf("open %s: %w", name, err))
			continue
		}
		if err := validateMetadata(name, reader.Metadata.DatabaseType); err != nil {
			_ = reader.Close()
			failures = append(failures, err)
			continue
		}
		opened[name] = reader
	}
	m.mu.Lock()
	old := m.readers
	m.readers = opened
	updateFailures := make(map[string]bool, len(m.updateFailures))
	for name, failed := range m.updateFailures {
		updateFailures[name] = failed
	}
	state := Health{Status: "ok", Databases: make(map[string]DatasetHealth, len(databaseNames))}
	for _, name := range databaseNames {
		id := databaseID(name)
		dataset := DatasetHealth{Status: "ok"}
		if opened[name] == nil {
			state.Missing = append(state.Missing, name)
			dataset.Missing = true
			dataset.Status = "degraded"
		}
		updated, updateErr := readUpdateTime(filepath.Join(m.dir, markerName(name)))
		if updateErr == nil {
			dataset.LastUpdated = updated
			if state.LastUpdated.Before(updated) {
				state.LastUpdated = updated
			}
		} else {
			dataset.Stale = true
			dataset.Status = "degraded"
		}
		if dataset.LastUpdated.IsZero() || time.Since(dataset.LastUpdated) > StaleAfter {
			dataset.Stale = true
			dataset.Status = "degraded"
		}
		if updateFailures[name] {
			dataset.Status = "degraded"
		}
		if dataset.Status != "ok" {
			state.Stale = state.Stale || dataset.Stale
			state.Status = "degraded"
		}
		state.Databases[id] = dataset
	}
	m.health = state
	m.mu.Unlock()
	for _, reader := range old {
		_ = reader.Close()
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	return nil
}

// Close closes all open MMDB readers.
func (m *Manager) Close() error {
	m.mu.Lock()
	readers := m.readers
	m.readers = make(map[string]*maxminddb.Reader)
	m.mu.Unlock()
	var failures []error
	for name, reader := range readers {
		if err := reader.Close(); err != nil {
			failures = append(failures, fmt.Errorf("close %s: %w", name, err))
		}
	}
	return errors.Join(failures...)
}

// Lookup returns whichever records exist for a public IP. Private, loopback,
// link-local, unspecified, and multicast addresses are deliberately not read.
func (m *Manager) Lookup(ip net.IP) (Result, error) {
	var result Result
	address, ok := netip.AddrFromSlice(ip)
	if !ok || !address.IsValid() || isInternalAddr(address.Unmap()) {
		return result, errors.New("GeoIP lookup requires a public IP address")
	}
	address = address.Unmap()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if reader := m.readers[CountryDatabase]; reader != nil {
		if err := reader.Lookup(address.AsSlice(), &result.Country); err != nil {
			return Result{}, fmt.Errorf("lookup GeoIP country: %w", err)
		}
	}
	if reader := m.readers[ASNDatabase]; reader != nil {
		if err := reader.Lookup(address.AsSlice(), &result.ASN); err != nil {
			return Result{}, fmt.Errorf("lookup GeoIP ASN: %w", err)
		}
	}
	cityName := CityIPv4Database
	if address.Is6() {
		cityName = CityIPv6Database
	}
	if reader := m.readers[cityName]; reader != nil {
		if err := reader.Lookup(address.AsSlice(), &result.City); err != nil {
			return Result{}, fmt.Errorf("lookup GeoIP city: %w", err)
		}
	}
	return result, nil
}

// ShouldBlock applies configured country rules as a deny-only signal. An
// allowlisted address, internal address, missing database, or lookup failure
// is not blocked; normal authentication and authorization must still run.
func (m *Manager) ShouldBlock(ip net.IP, allowlisted bool, denyCountries, allowCountries []string) (bool, string) {
	return m.ShouldBlockWithPolicy(ip, allowlisted, denyCountries, allowCountries, "allow", false, "allow")
}

// ShouldBlockWithPolicy applies country and explicitly selected unknown/Tor policies.
func (m *Manager) ShouldBlockWithPolicy(ip net.IP, allowlisted bool, denyCountries, allowCountries []string, unknownBehavior string, isTor bool, torBehavior string) (bool, string) {
	blocked, country, _ := m.CountryPolicy(ip, allowlisted, denyCountries, allowCountries, unknownBehavior, isTor, torBehavior)
	return blocked, country
}

// CountryPolicy reports whether a usable country lookup was available when a
// configured country policy needed one. Unavailable lookups always fail open.
func (m *Manager) CountryPolicy(ip net.IP, allowlisted bool, denyCountries, allowCountries []string, unknownBehavior string, isTor bool, torBehavior string) (bool, string, bool) {
	if allowlisted || (len(ip) > 0 && isInternalIP(ip)) {
		return false, "", true
	}
	if isTor {
		return torBehavior == "block", "TOR", true
	}
	if len(denyCountries) == 0 && len(allowCountries) == 0 && unknownBehavior != "block" {
		return false, "", true
	}
	if len(ip) == 0 {
		return false, "", false
	}
	m.mu.RLock()
	countryReaderAvailable := m.readers[CountryDatabase] != nil
	m.mu.RUnlock()
	if !countryReaderAvailable {
		return false, "", false
	}
	result, err := m.Lookup(ip)
	if err != nil {
		return false, "", false
	}
	if !validCountryCode(result.Country.Code()) {
		return unknownBehavior == "block", "UNKNOWN", true
	}
	country := strings.ToUpper(result.Country.Code())
	if len(allowCountries) > 0 {
		if !containsCountry(allowCountries, country) {
			return true, country, true
		}
		return false, "", true
	}
	if containsCountry(denyCountries, country) {
		return true, country, true
	}
	return false, "", true
}

// Status reports missing files and freshness. A stale database remains usable.
func (m *Manager) Status(now time.Time) Health {
	if now.IsZero() {
		now = time.Now()
	}
	m.mu.RLock()
	state := m.health
	state.Missing = append([]string(nil), state.Missing...)
	state.Databases = make(map[string]DatasetHealth, len(m.health.Databases))
	for id, dataset := range m.health.Databases {
		if dataset.LastUpdated.IsZero() || now.Sub(dataset.LastUpdated) > StaleAfter {
			dataset.Stale = true
			dataset.Status = "degraded"
		}
		if dataset.Missing || dataset.Stale {
			state.Status = "degraded"
		}
		state.Databases[id] = dataset
	}
	m.mu.RUnlock()
	if state.LastUpdated.IsZero() || now.Sub(state.LastUpdated) > StaleAfter {
		state.Stale = true
		state.Status = "degraded"
	}
	return state
}

func initialHealth() Health {
	state := Health{Status: "degraded", Stale: true, Databases: make(map[string]DatasetHealth, len(databaseNames))}
	for _, name := range databaseNames {
		state.Missing = append(state.Missing, name)
		state.Databases[databaseID(name)] = DatasetHealth{Status: "degraded", Missing: true, Stale: true}
	}
	return state
}

func databaseID(name string) string {
	switch name {
	case ASNDatabase:
		return "asn"
	case CountryDatabase:
		return "country"
	case CityIPv4Database:
		return "city_ipv4"
	case CityIPv6Database:
		return "city_ipv6"
	default:
		return ""
	}
}

func markerName(name string) string { return databaseID(name) + ".last_updated" }

func (m *Manager) ensureDirectory() error {
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return fmt.Errorf("create GeoIP directory: %w", err)
	}
	info, err := os.Lstat(m.dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("GeoIP path must be a real directory")
	}
	if err := os.Chmod(m.dir, 0700); err != nil {
		return fmt.Errorf("protect GeoIP directory: %w", err)
	}
	return nil
}

func isInternalAddr(address netip.Addr) bool {
	return !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified()
}

func isInternalIPBytes(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	return !ok || isInternalAddr(address.Unmap())
}

func validCountryCode(value string) bool {
	value = strings.ToUpper(value)
	return len(value) == 2 && value[0] >= 'A' && value[0] <= 'Z' && value[1] >= 'A' && value[1] <= 'Z'
}

func containsCountry(values []string, country string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), country) {
			return true
		}
	}
	return false
}

var databaseNames = []string{ASNDatabase, CountryDatabase, CityIPv4Database, CityIPv6Database}

const maxDatabaseBytes = 1024 * 1024 * 1024

func isInternalIP(ip net.IP) bool { return isInternalIPBytes(ip) }
