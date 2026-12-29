package server

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

const maxMailboxImportBytes = 1 << 20
const maxMailboxImportRows = 5000

type mailboxImportResult struct {
	Row     int    `json:"row"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

func (s *Server) handleMailUsersImportAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mailbox storage is not available.", "")
		return
	}
	if mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])); mediaType != "text/csv" && mediaType != "application/csv" {
		writeBearerError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Send the import as text/csv.", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMailboxImportBytes)
	reader := csv.NewReader(r.Body)
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeBearerError(w, http.StatusRequestEntityTooLarge, "UPLOAD_TOO_LARGE", "The CSV exceeds the upload size limit.", "")
			return
		}
		writeBearerError(w, http.StatusBadRequest, "INVALID_CSV", "The CSV header is missing or invalid.", "")
		return
	}
	columns := make(map[string]int, len(header))
	for index, name := range header {
		name = strings.ToLower(strings.TrimSpace(name))
		if index == 0 {
			name = strings.TrimPrefix(name, "\ufeff")
		}
		if name == "" || columns[name] != 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_CSV", "The CSV header contains an empty or duplicate column.", "")
			return
		}
		columns[name] = index + 1
	}
	for _, required := range []string{"org_id", "domain_id", "email", "password", "name", "quota_mb", "enabled"} {
		if columns[required] == 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_CSV", "The CSV header is missing a required column.", "")
			return
		}
	}
	if len(columns) != 7 {
		writeBearerError(w, http.StatusBadRequest, "INVALID_CSV", "The CSV header contains an unsupported column.", "")
		return
	}
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	records := make([][]string, 0)
	for {
		row, readErr := reader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(readErr, &tooLarge) {
				writeBearerError(w, http.StatusRequestEntityTooLarge, "UPLOAD_TOO_LARGE", "The CSV exceeds the upload size limit.", "")
				return
			}
			writeBearerError(w, http.StatusBadRequest, "INVALID_CSV", "The CSV data is malformed.", "")
			return
		}
		if len(records) >= maxMailboxImportRows {
			writeBearerError(w, http.StatusRequestEntityTooLarge, "TOO_MANY_ROWS", "The CSV exceeds the maximum number of mailbox rows.", "")
			return
		}
		records = append(records, row)
	}
	results := make([]mailboxImportResult, 0)
	for rowIndex, row := range records {
		result := mailboxImportResult{Row: rowIndex + 2}
		input, valid := parseMailboxImportRow(row, columns)
		if !valid {
			result.Error = "INVALID_ROW"
			results = append(results, result)
			continue
		}
		err := s.store.CreateManagedMailbox(ctx, principal, input.OrgID, input.DomainID, input.Email, input.Password, input.Name, input.QuotaMB, input.Enabled)
		if err != nil {
			result.Error = "CREATE_FAILED"
		} else {
			result.Success = true
		}
		results = append(results, result)
	}
	imported := 0
	for _, result := range results {
		if result.Success {
			imported++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"total": len(results), "imported": imported, "failed": len(results) - imported, "results": results}})
}

func (s *Server) handleMailUsersExportAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mailbox storage is not available.", "")
		return
	}
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	items, err := s.store.ListManagedMailboxes(ctx, principal, 0)
	if err != nil {
		writeManagedMailboxAPIError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mail-users.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	writer := csv.NewWriter(w)
	if err := writer.Write([]string{"org_id", "domain_id", "email", "name", "quota_mb", "enabled"}); err != nil {
		return
	}
	for _, item := range items {
		if err := writer.Write([]string{strconv.FormatInt(item.OrgID, 10), strconv.FormatInt(item.DomainID, 10), spreadsheetSafe(item.Email), spreadsheetSafe(item.Name), strconv.FormatInt(item.QuotaMB, 10), strconv.FormatBool(item.Enabled)}); err != nil {
			return
		}
	}
	writer.Flush()
}

type mailboxImportInput struct {
	OrgID    int64
	DomainID int64
	Email    string
	Password string
	Name     string
	QuotaMB  int64
	Enabled  bool
}

func parseMailboxImportRow(row []string, columns map[string]int) (mailboxImportInput, bool) {
	if len(row) != len(columns) {
		return mailboxImportInput{}, false
	}
	rawValue := func(name string) string {
		position := columns[name] - 1
		if position < 0 || position >= len(row) {
			return ""
		}
		return row[position]
	}
	value := func(name string) string { return strings.TrimSpace(rawValue(name)) }
	orgID, orgErr := strconv.ParseInt(value("org_id"), 10, 64)
	domainID, domainErr := strconv.ParseInt(value("domain_id"), 10, 64)
	quota, quotaErr := strconv.ParseInt(value("quota_mb"), 10, 64)
	enabled, enabledErr := config.ParseBool(value("enabled"), true)
	input := mailboxImportInput{OrgID: orgID, DomainID: domainID, Email: value("email"), Password: rawValue("password"), Name: value("name"), QuotaMB: quota, Enabled: enabled}
	valid := orgErr == nil && orgID > 0 && domainErr == nil && domainID > 0 && validMailAddress(input.Email) && validManagedMailboxPassword(input.Password) && len(input.Name) <= 100 && quotaErr == nil && quota >= 0 && quota <= 1_000_000 && enabledErr == nil
	return input, valid
}

func spreadsheetSafe(value string) string {
	value = strings.TrimSpace(value)
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}
