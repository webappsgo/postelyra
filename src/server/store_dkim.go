package server

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"
)

func (s *SQLPanelStore) CreateDKIMKey(ctx context.Context, domainID int64, selector, encryptedPrivateKey, publicKey string) error {
	if domainID < 1 || !validDKIMSelector(selector) || !strings.HasPrefix(encryptedPrivateKey, "enc:v1:") || publicKey == "" {
		return ErrInvalidRequest
	}
	_, err := usersExec(ctx, s.db, s.query(`INSERT INTO mail_dkim_keys (domain_id,selector,private_key,public_key,key_size,enabled) VALUES (?,?,?,?,2048,1)`), domainID, selector, encryptedPrivateKey, publicKey)
	if isConflict(err) {
		return ErrResourceConflict
	}
	return err
}

func (s *SQLPanelStore) GetDKIMRecord(ctx context.Context, domainID int64) (DKIMRecord, error) {
	var record DKIMRecord
	err := usersRow(ctx, s.db, s.query(`SELECT selector,public_key FROM mail_dkim_keys WHERE domain_id=? AND enabled=1 ORDER BY id DESC LIMIT 1`), domainID).Scan(&record.Selector, &record.PublicKey)
	if err == sql.ErrNoRows {
		return DKIMRecord{}, ErrResourceNotFound
	}
	return record, err
}

func (s *SQLPanelStore) ListMailDNSRecords(ctx context.Context, domainID int64, mxHost string) ([]MailDNSRecord, error) {
	var domain string
	if err := usersRow(ctx, s.db, s.query(`SELECT domain FROM mail_domains WHERE id=?`), domainID).Scan(&domain); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrResourceNotFound
		}
		return nil, err
	}
	records := make([]MailDNSRecord, 0, 4)
	if validDomain(mxHost) {
		records = append(records, MailDNSRecord{Name: domain, Type: "MX", Value: mxHost, Priority: 10})
	}
	spfValue := "mx -all"
	var configuredSPF string
	if err := usersRow(ctx, s.db, s.query(`SELECT policy FROM mail_spf_records WHERE domain_id=? AND enabled=1`), domainID).Scan(&configuredSPF); err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if configuredSPF != "" {
		spfValue = strings.TrimSpace(configuredSPF)
	}
	if !strings.HasPrefix(strings.ToLower(spfValue), "v=spf1") {
		spfValue = "v=spf1 " + spfValue
	}
	records = append(records, MailDNSRecord{Name: domain, Type: "TXT", Value: spfValue})
	dmarcValue := "v=DMARC1; p=none"
	var policy, subdomain, rua string
	var percentage int
	err := usersRow(ctx, s.db, s.query(`SELECT policy,COALESCE(subdomain_policy,''),percentage,COALESCE(rua_email,'') FROM mail_dmarc_policies WHERE domain_id=? AND enabled=1`), domainID).Scan(&policy, &subdomain, &percentage, &rua)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if err == nil {
		if policy != "none" && policy != "quarantine" && policy != "reject" {
			policy = "none"
		}
		dmarcValue = "v=DMARC1; p=" + policy
		if subdomain == "none" || subdomain == "quarantine" || subdomain == "reject" {
			dmarcValue += "; sp=" + subdomain
		}
		if percentage >= 0 && percentage < 100 {
			dmarcValue += "; pct=" + strconv.Itoa(percentage)
		}
		if validMailAddress(rua) {
			dmarcValue += "; rua=mailto:" + rua
		}
	}
	records = append(records, MailDNSRecord{Name: "_dmarc." + domain, Type: "TXT", Value: dmarcValue})
	dkim, err := s.GetDKIMRecord(ctx, domainID)
	if err != nil && err != ErrResourceNotFound {
		return nil, err
	}
	if err == nil {
		records = append(records, MailDNSRecord{Name: dkim.Selector + "._domainkey." + domain, Type: "TXT", Value: "v=DKIM1; k=rsa; p=" + dkim.PublicKey})
	}
	return records, nil
}

func (s *SQLPanelStore) SaveMailDNSPolicy(ctx context.Context, domainID int64, spf, dmarcPolicy, subdomainPolicy string, percentage int, ruaEmail string) error {
	if _, err := s.GetMailDNSPolicy(ctx, domainID); err != nil {
		return err
	}
	spf = strings.TrimSpace(spf)
	if spf == "" {
		return ErrInvalidRequest
	}
	if !strings.HasPrefix(strings.ToLower(spf), "v=spf1") {
		spf = "v=spf1 " + spf
	}
	if domainID < 1 || len(spf) > 255 || strings.ContainsAny(spf, "\r\n") || !validDMARCPolicy(dmarcPolicy) || subdomainPolicy != "" && !validDMARCPolicy(subdomainPolicy) || percentage < 0 || percentage > 100 || ruaEmail != "" && !validMailAddress(ruaEmail) {
		return ErrInvalidRequest
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		spfUpdate, err := tx.ExecContext(ctx, s.query(`UPDATE mail_spf_records SET policy=?,enabled=1,updated_at=? WHERE domain_id=?`), spf, time.Now().UTC().Unix(), domainID)
		if err != nil {
			return err
		}
		spfRows, err := spfUpdate.RowsAffected()
		if err != nil {
			return err
		}
		if spfRows == 0 {
			if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO mail_spf_records (domain_id,policy,enabled) VALUES (?,?,1)`), domainID, spf); err != nil {
				return err
			}
		}
		dmarcUpdate, err := tx.ExecContext(ctx, s.query(`UPDATE mail_dmarc_policies SET policy=?,subdomain_policy=?,percentage=?,rua_email=?,enabled=1,updated_at=? WHERE domain_id=?`), dmarcPolicy, subdomainPolicy, percentage, ruaEmail, time.Now().UTC().Unix(), domainID)
		if err != nil {
			return err
		}
		dmarcRows, err := dmarcUpdate.RowsAffected()
		if err != nil {
			return err
		}
		if dmarcRows == 0 {
			if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO mail_dmarc_policies (domain_id,policy,subdomain_policy,percentage,rua_email,enabled) VALUES (?,?,?,?,?,1)`), domainID, dmarcPolicy, subdomainPolicy, percentage, ruaEmail); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLPanelStore) GetMailDNSPolicy(ctx context.Context, domainID int64) (MailDNSPolicy, error) {
	var domainExists int
	if err := usersRow(ctx, s.db, s.query(`SELECT COUNT(*) FROM mail_domains WHERE id=?`), domainID).Scan(&domainExists); err != nil {
		return MailDNSPolicy{}, err
	}
	if domainExists == 0 {
		return MailDNSPolicy{}, ErrResourceNotFound
	}
	policy := MailDNSPolicy{SPF: "v=spf1 mx -all", DMARCPolicy: "none", Percentage: 100}
	var spf string
	if err := usersRow(ctx, s.db, s.query(`SELECT policy FROM mail_spf_records WHERE domain_id=? AND enabled=1`), domainID).Scan(&spf); err != nil && err != sql.ErrNoRows {
		return MailDNSPolicy{}, err
	}
	if spf != "" {
		if !strings.HasPrefix(strings.ToLower(spf), "v=spf1") {
			spf = "v=spf1 " + spf
		}
		policy.SPF = spf
	}
	err := usersRow(ctx, s.db, s.query(`SELECT policy,COALESCE(subdomain_policy,''),percentage,COALESCE(rua_email,'') FROM mail_dmarc_policies WHERE domain_id=? AND enabled=1`), domainID).Scan(&policy.DMARCPolicy, &policy.SubdomainPolicy, &policy.Percentage, &policy.AggregateAddress)
	if err != nil && err != sql.ErrNoRows {
		return MailDNSPolicy{}, err
	}
	if err == nil && !validDMARCPolicy(policy.DMARCPolicy) {
		policy.DMARCPolicy = "none"
	}
	if err == nil && policy.SubdomainPolicy != "" && !validDMARCPolicy(policy.SubdomainPolicy) {
		policy.SubdomainPolicy = ""
	}
	if policy.Percentage < 0 || policy.Percentage > 100 {
		policy.Percentage = 100
	}
	if !validMailAddress(policy.AggregateAddress) {
		policy.AggregateAddress = ""
	}
	return policy, nil
}

func validDMARCPolicy(policy string) bool {
	return policy == "none" || policy == "quarantine" || policy == "reject"
}

func validDKIMSelector(selector string) bool {
	if len(selector) < 1 || len(selector) > 63 {
		return false
	}
	for _, r := range selector {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}
