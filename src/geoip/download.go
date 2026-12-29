package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang"
	"github.com/webappsgo/postelyra/src/common"
)

type httpClient struct{ client *http.Client }

func newHTTPClient() *httpClient {
	return &httpClient{client: &http.Client{Timeout: 2 * time.Minute}}
}

func (c *httpClient) download(ctx context.Context, address string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "postelyra-geoip-updater")
	response, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request release asset: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close GeoIP response")
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release server returned HTTP %d", response.StatusCode)
	}
	if response.ContentLength > limit {
		return nil, errors.New("release asset exceeds the size limit")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read release asset: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, errors.New("release asset exceeds the size limit")
	}
	return body, nil
}

func validateMMDB(filename string, contents []byte) error {
	reader, err := maxminddb.FromBytes(contents)
	if err != nil {
		return fmt.Errorf("invalid MMDB: %w", err)
	}
	defer common.CloseOnReturn(reader, "close GeoIP database reader")
	metadata := reader.Metadata
	if err := validateMetadata(filename, metadata.DatabaseType); err != nil {
		return err
	}
	if metadata.BuildEpoch == 0 || metadata.BuildEpoch > uint(time.Now().Add(48*time.Hour).Unix()) {
		return errors.New("MMDB build_epoch is outside the supported range")
	}
	if metadata.NodeCount == 0 || metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32 {
		return errors.New("MMDB search-tree metadata is invalid")
	}
	address := net.ParseIP("8.8.8.8")
	if filename == CityIPv6Database {
		address = net.ParseIP("2001:4860:4860::8888")
	}
	var record map[string]any
	if err := reader.Lookup(address, &record); err != nil {
		return fmt.Errorf("MMDB known-address lookup failed: %w", err)
	}
	if len(record) == 0 {
		return errors.New("MMDB known-address lookup returned no record")
	}
	return nil
}

func validateMetadata(filename, databaseType string) error {
	expected := map[string]string{
		ASNDatabase:      "ASN (compat=GeoLite2-ASN)",
		CountryDatabase:  "Country (compat=GeoLite2-Country)",
		CityIPv4Database: "city ipv4",
		CityIPv6Database: "city ipv6",
	}
	want, ok := expected[filename]
	if !ok || databaseType != want {
		return fmt.Errorf("unexpected %s database_type %q", filename, databaseType)
	}
	return nil
}

func atomicReplace(directory, filename string, contents []byte) error {
	if filepath.Base(filename) != filename || filename == "." || filename == ".." {
		return errors.New("GeoIP asset name must be a plain filename")
	}
	temporary, err := os.CreateTemp(directory, ".geoip-update-*")
	if err != nil {
		return fmt.Errorf("create temporary asset: %w", err)
	}
	temporaryPath := temporary.Name()
	defer common.RemoveOnReturn(temporaryPath, "remove temporary GeoIP asset")
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect temporary asset: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary asset: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary asset: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary asset: %w", err)
	}
	if err := os.Rename(temporaryPath, filepath.Join(directory, filename)); err != nil {
		return fmt.Errorf("replace GeoIP asset: %w", err)
	}
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open GeoIP directory: %w", err)
	}
	defer common.CloseOnReturn(directoryHandle, "sync GeoIP directory")
	if err := directoryHandle.Sync(); err != nil {
		return fmt.Errorf("sync GeoIP directory: %w", err)
	}
	return nil
}

func readUpdateTime(filename string) (time.Time, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return time.Time{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return time.Time{}, errors.New("GeoIP update marker must be a regular file")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return time.Time{}, err
	}
	updated, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}, fmt.Errorf("parse GeoIP update marker: %w", err)
	}
	return updated.UTC(), nil
}
