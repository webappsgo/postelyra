package securitydata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	nvdPageSize  = 2000
	nvdPageLimit = 64 << 20
)

type nvdPage struct {
	StartIndex      int `json:"startIndex"`
	ResultsPerPage  int `json:"resultsPerPage"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

type NVDUpdater struct {
	Source      string
	APIKey      string
	Client      *http.Client
	Now         func() time.Time
	mu          sync.Mutex
	lastRequest time.Time
}

func DatasetStatus(dataPath, markerPath string, now time.Time) string {
	_, updated, err := readNVDState(dataPath, markerPath)
	if err != nil {
		return "error"
	}
	if now.Sub(updated) > 72*time.Hour || updated.After(now.Add(5*time.Minute)) {
		return "degraded"
	}
	return "healthy"
}

func FileDatasetStatus(dataPath, markerPath string, now time.Time) string {
	info, err := os.Stat(dataPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return "error"
	}
	marker, err := os.ReadFile(markerPath)
	if err != nil {
		return "error"
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil {
		return "error"
	}
	if now.Sub(updated) > 72*time.Hour || updated.After(now.Add(5*time.Minute)) {
		return "degraded"
	}
	return "healthy"
}

func (u *NVDUpdater) Update(ctx context.Context, directory string) error {
	if u == nil {
		return errors.New("NVD updater is unavailable")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	source := strings.TrimSpace(u.Source)
	if source == "" {
		source = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	parsed, err := url.Parse(source)
	if err != nil || parsed.Scheme != "https" && parsed.Scheme != "http" || parsed.Host == "" {
		return errors.New("invalid NVD source URL")
	}
	client := u.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	now := time.Now().UTC()
	if u.Now != nil {
		now = u.Now().UTC()
	}
	dataPath := filepath.Join(directory, "nvd.json")
	markerPath := filepath.Join(directory, ".last_updated")
	previous, markerTime, err := readNVDState(dataPath, markerPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	full := errors.Is(err, os.ErrNotExist)
	merged := make(map[string]json.RawMessage, len(previous))
	for _, record := range previous {
		id, err := nvdID(record)
		if err != nil {
			return fmt.Errorf("validate existing NVD record: %w", err)
		}
		merged[id] = record
	}
	windows := [][2]time.Time{{}}
	if !full {
		windows = nil
		for start := markerTime; start.Before(now); {
			end := start.Add(120 * 24 * time.Hour)
			if end.After(now) {
				end = now
			}
			windows = append(windows, [2]time.Time{start, end})
			start = end
		}
	}
	for _, window := range windows {
		expectedTotal := -1
		for startIndex := 0; ; startIndex += nvdPageSize {
			page, err := u.fetchPage(ctx, client, parsed, window, full, startIndex)
			if err != nil {
				return err
			}
			if expectedTotal == -1 {
				expectedTotal = page.TotalResults
			}
			if page.StartIndex != startIndex || page.TotalResults < 0 || page.TotalResults != expectedTotal || len(page.Vulnerabilities) > nvdPageSize || len(page.Vulnerabilities) == 0 && startIndex < page.TotalResults {
				return errors.New("NVD returned an incomplete page")
			}
			for _, item := range page.Vulnerabilities {
				if len(item.CVE) == 0 || !json.Valid(item.CVE) {
					return errors.New("NVD returned an invalid CVE record")
				}
				id, err := nvdID(item.CVE)
				if err != nil {
					return err
				}
				merged[id] = append(json.RawMessage(nil), item.CVE...)
			}
			if startIndex+len(page.Vulnerabilities) >= page.TotalResults {
				break
			}
			if len(page.Vulnerabilities) != nvdPageSize {
				return errors.New("NVD pagination ended before all results were downloaded")
			}
		}
	}
	if len(merged) == 0 {
		return errors.New("NVD update produced no valid records")
	}
	records := make([]json.RawMessage, 0, len(merged))
	ids := make([]string, 0, len(merged))
	for id := range merged {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		records = append(records, merged[id])
	}
	encoded, err := json.Marshal(records)
	if err != nil {
		return fmt.Errorf("encode NVD database: %w", err)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create NVD directory: %w", err)
	}
	if err := atomicWrite(dataPath, encoded, 0600); err != nil {
		return fmt.Errorf("replace NVD database: %w", err)
	}
	if err := atomicWrite(markerPath, []byte(now.Format(time.RFC3339)+"\n"), 0600); err != nil {
		return fmt.Errorf("write NVD freshness marker: %w", err)
	}
	return nil
}

func (u *NVDUpdater) fetchPage(ctx context.Context, client *http.Client, source *url.URL, window [2]time.Time, full bool, startIndex int) (nvdPage, error) {
	interval := 6100 * time.Millisecond
	if strings.TrimSpace(u.APIKey) != "" {
		interval = 610 * time.Millisecond
	}
	if !u.lastRequest.IsZero() {
		wait := time.Until(u.lastRequest.Add(interval))
		if wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return nvdPage{}, ctx.Err()
			case <-timer.C:
			}
		}
	}
	query := source.Query()
	query.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
	query.Set("startIndex", strconv.Itoa(startIndex))
	if !full {
		query.Set("lastModStartDate", window[0].Format("2006-01-02T15:04:05.000Z07:00"))
		query.Set("lastModEndDate", window[1].Format("2006-01-02T15:04:05.000Z07:00"))
	}
	requestURL := *source
	requestURL.RawQuery = query.Encode()
	pageContext, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(pageContext, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return nvdPage{}, err
	}
	if key := strings.TrimSpace(u.APIKey); key != "" {
		request.Header.Set("apiKey", key)
	}
	u.lastRequest = time.Now()
	response, err := client.Do(request)
	if err != nil {
		return nvdPage{}, fmt.Errorf("request NVD page %d: %w", startIndex, err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		closeErr := response.Body.Close()
		if closeErr != nil {
			return nvdPage{}, errors.Join(fmt.Errorf("NVD page %d returned HTTP %d", startIndex, response.StatusCode), closeErr)
		}
		return nvdPage{}, fmt.Errorf("NVD page %d returned HTTP %d", startIndex, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, nvdPageLimit+1))
	closeErr := response.Body.Close()
	if err != nil {
		return nvdPage{}, errors.Join(fmt.Errorf("read NVD page %d: %w", startIndex, err), closeErr)
	}
	if closeErr != nil {
		return nvdPage{}, fmt.Errorf("close NVD page %d response: %w", startIndex, closeErr)
	}
	if len(body) > nvdPageLimit || !json.Valid(body) {
		return nvdPage{}, errors.New("NVD returned an oversized or invalid response")
	}
	var page nvdPage
	if err := json.Unmarshal(body, &page); err != nil {
		return nvdPage{}, fmt.Errorf("decode NVD page %d: %w", startIndex, err)
	}
	return page, nil
}

func readNVDState(dataPath, markerPath string) ([]json.RawMessage, time.Time, error) {
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return nil, time.Time{}, err
	}
	var records []json.RawMessage
	if err := json.Unmarshal(data, &records); err != nil || len(records) == 0 {
		return nil, time.Time{}, errors.New("existing NVD database is invalid")
	}
	marker, err := os.ReadFile(markerPath)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("read NVD freshness marker: %w", err)
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil {
		return nil, time.Time{}, errors.New("existing NVD freshness marker is invalid")
	}
	return records, updated, nil
}

func nvdID(record json.RawMessage) (string, error) {
	var value struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(record, &value); err != nil || strings.TrimSpace(value.ID) == "" {
		return "", errors.New("NVD record has no CVE id")
	}
	return value.ID, nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".nvd-*.tmp")
	if err != nil {
		return err
	}
	name := file.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(name)
		}
	}()
	if err := file.Chmod(mode); err != nil {
		return errors.Join(err, file.Close())
	}
	if _, err := io.Copy(file, bytes.NewReader(data)); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	committed = true
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	return errors.Join(syncErr, dir.Close())
}
