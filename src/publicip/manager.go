package publicip

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/postelyra/src/database"
)

const (
	ipv4Key    = "public_ip_ipv4"
	ipv6Key    = "public_ip_ipv6"
	checkedKey = "public_ip_checked_at"
)

type Snapshot struct {
	IPv4      string     `json:"ipv4,omitempty"`
	IPv6      string     `json:"ipv6,omitempty"`
	CheckedAt *time.Time `json:"last_checked,omitempty"`
}

type Manager struct {
	db            *database.DB
	snapshotMu    sync.RWMutex
	snapshot      Snapshot
	discover      func(context.Context) (Snapshot, error)
	ipv4Endpoints []string
	ipv4Client    *http.Client
	ipv6Lookup    func() string
}

func NewManager(db *database.DB) (*Manager, error) {
	if db == nil || !db.Ready() {
		return nil, errors.New("public IP database is required")
	}
	m := &Manager{
		db: db,
		ipv4Endpoints: []string{
			"https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com", "https://checkip.amazonaws.com",
		},
		ipv4Client: &http.Client{Timeout: 5 * time.Second},
	}
	m.discover = m.discoverPublicIPs
	return m, nil
}

func (m *Manager) Refresh(ctx context.Context) error {
	snapshot, err := m.discover(ctx)
	if err != nil {
		return err
	}
	checkedAt := time.Now().UTC()
	snapshot.CheckedAt = &checkedAt
	values := map[string]string{
		ipv4Key:    snapshot.IPv4,
		ipv6Key:    snapshot.IPv6,
		checkedKey: snapshot.CheckedAt.Format(time.RFC3339Nano),
	}
	err = m.db.WriteServer(ctx, func(tx *sql.Tx) error {
		query := "INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at"
		switch m.db.Driver() {
		case "mysql":
			query = "INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value), updated_at=VALUES(updated_at)"
		case "sqlserver":
			query = "MERGE INTO app_secrets WITH (HOLDLOCK) AS target USING (VALUES (?, ?, ?)) AS source(name, value, updated_at) ON target.name=source.name WHEN MATCHED THEN UPDATE SET value=source.value, updated_at=source.updated_at WHEN NOT MATCHED THEN INSERT (name,value,updated_at) VALUES (source.name,source.value,source.updated_at);"
		}
		query = m.db.Bind(query)
		for key, value := range values {
			if _, err := tx.ExecContext(ctx, query, key, value, checkedAt.Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("persist public IP discovery: %w", err)
	}
	m.snapshotMu.Lock()
	m.snapshot = snapshot
	m.snapshotMu.Unlock()
	return nil
}

// CachedSnapshot returns the last successfully persisted public IP discovery.
func (m *Manager) CachedSnapshot() Snapshot {
	m.snapshotMu.RLock()
	defer m.snapshotMu.RUnlock()
	return m.snapshot
}

func (m *Manager) Snapshot(ctx context.Context) (Snapshot, error) {
	var result Snapshot
	var checked string
	for key, target := range map[string]*string{ipv4Key: &result.IPv4, ipv6Key: &result.IPv6, checkedKey: &checked} {
		if err := m.db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{key}, target); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Snapshot{}, err
		}
	}
	var err error
	if err != nil {
		return Snapshot{}, err
	}
	if checked != "" {
		checkedAt, parseErr := time.Parse(time.RFC3339Nano, checked)
		if parseErr != nil {
			return Snapshot{}, fmt.Errorf("parse public IP discovery time: %w", parseErr)
		}
		result.CheckedAt = &checkedAt
	}
	return result, nil
}

func (m *Manager) discoverPublicIPs(ctx context.Context) (Snapshot, error) {
	ipv4 := m.lookupIPv4(ctx)
	ipv6 := m.lookupIPv6()
	if m.ipv6Lookup != nil {
		ipv6 = m.ipv6Lookup()
	}
	if ipv4 == "" && ipv6 == "" {
		return Snapshot{}, errors.New("public IP discovery found no public address")
	}
	return Snapshot{IPv4: ipv4, IPv6: ipv6}, nil
}

func (m *Manager) lookupIPv4(ctx context.Context) string {
	client := m.ipv4Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	endpoints := m.ipv4Endpoints
	if len(endpoints) == 0 {
		endpoints = []string{"https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com", "https://checkip.amazonaws.com"}
	}
	for _, endpoint := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			continue
		}
		response, err := client.Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 64))
		_ = response.Body.Close()
		ip := net.ParseIP(strings.TrimSpace(string(body)))
		if readErr == nil && response.StatusCode == http.StatusOK && validPublicIPv4(ip) {
			return ip.String()
		}
	}
	return ""
}

func validPublicIPv4(ip net.IP) bool {
	return ip != nil && ip.To4() != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

func (m *Manager) lookupIPv6() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil {
				continue
			}
			if ip.To4() == nil && ip.IsGlobalUnicast() && (len(ip) != net.IPv6len || ip[0]&0xfe != 0xfc) {
				return ip.String()
			}
		}
	}
	return ""
}
