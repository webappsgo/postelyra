package server

import (
	"context"
	"errors"
)

var (
	ErrResourceNotFound = errors.New("resource not found")
	ErrResourceConflict = errors.New("resource conflict")
	ErrAccessDenied     = errors.New("access denied")
	ErrInvalidRequest   = errors.New("invalid request")
)

// OrganizationView is the safe organization data exposed to server pages.
type OrganizationView struct {
	ID          int64
	Name        string
	Slug        string
	Description string
	Role        string
	MemberCount int
}

// DomainView contains no secret material.
type DomainView struct {
	ID          int64  `json:"id"`
	Domain      string `json:"domain"`
	Description string `json:"description"`
	Active      bool   `json:"enabled"`
	OrgID       int64  `json:"org_id"`
}

// ForwardView exposes a mailbox forwarding rule without stored credentials.
type ForwardView struct {
	ID           int64    `json:"id"`
	OrgID        int64    `json:"org_id"`
	MailboxID    int64    `json:"mailbox_id"`
	Source       string   `json:"source"`
	Destinations []string `json:"destinations"`
	KeepLocal    bool     `json:"keep_local"`
	Enabled      bool     `json:"enabled"`
}

// ForwardStore is the tenant-aware persistence boundary for mail forwarding.
type ForwardStore interface {
	ListForwards(context.Context, Principal, int64) ([]ForwardView, error)
	CreateForward(context.Context, Principal, int64, int64, []string, bool, bool) error
	UpdateForward(context.Context, Principal, int64, int64, int64, []string, bool, bool) error
	DeleteForward(context.Context, Principal, int64, int64) error
}

// TransportView contains mail routing settings and only reports whether a
// relay password is configured; secret material is never returned.
type TransportView struct {
	ID                 int64  `json:"id"`
	Domain             string `json:"domain"`
	Transport          string `json:"transport"`
	NextHop            string `json:"next_hop"`
	Username           string `json:"username"`
	PasswordConfigured bool   `json:"password_configured"`
	Active             bool   `json:"active"`
}

// TransportStore is the persistence boundary for operator-managed relays.
type TransportStore interface {
	ListTransports(context.Context) ([]TransportView, error)
	CreateTransport(context.Context, string, string, string, string, string, bool) error
	UpdateTransport(context.Context, int64, string, string, string, string, string, bool, bool) error
	DeleteTransport(context.Context, int64) error
}

// DKIMStore persists encrypted private keys and exposes only public DNS data.
type DKIMStore interface {
	CreateDKIMKey(context.Context, int64, string, string, string) error
	GetDKIMRecord(context.Context, int64) (DKIMRecord, error)
	ListMailDNSRecords(context.Context, int64, string) ([]MailDNSRecord, error)
	GetMailDNSPolicy(context.Context, int64) (MailDNSPolicy, error)
	SaveMailDNSPolicy(context.Context, int64, string, string, string, int, string) error
}

// DKIMRecord contains the selector and public key required to publish DNS.
type DKIMRecord struct {
	Selector  string `json:"selector"`
	PublicKey string `json:"public_key"`
}

// MailDNSRecord is a DNS value required or recommended for a hosted mail domain.
type MailDNSRecord struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Priority int    `json:"priority,omitempty"`
}

// MailDNSPolicy contains editable SPF and DMARC settings for one domain.
type MailDNSPolicy struct {
	SPF              string `json:"spf"`
	DMARCPolicy      string `json:"dmarc_policy"`
	SubdomainPolicy  string `json:"subdomain_policy"`
	Percentage       int    `json:"percentage"`
	AggregateAddress string `json:"aggregate_address"`
}

// AliasView contains the tenant-owned alias fields needed by APIs and pages.
type AliasView struct {
	ID          int64  `json:"id"`
	OrgID       int64  `json:"org_id"`
	DomainID    int64  `json:"domain_id"`
	Domain      string `json:"domain"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Enabled     bool   `json:"enabled"`
}

// MailboxView contains safe mailbox metadata and never includes password hashes.
type MailboxView struct {
	ID        int64
	Email     string
	QuotaUsed int64
	Quota     int64
	Enabled   bool
}

// ManagedMailboxView contains API and management-page fields without credentials.
type ManagedMailboxView struct {
	ID       int64  `json:"id"`
	OrgID    int64  `json:"org_id"`
	DomainID int64  `json:"domain_id"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	QuotaMB  int64  `json:"quota_mb"`
	Enabled  bool   `json:"enabled"`
}

// OrganizationMemberView contains the minimum member details needed by the UI.
type OrganizationMemberView struct {
	Username string
	Role     string
	JoinedAt string
}

// MailUserView contains the current account's safe self-service data.
type MailUserView struct {
	Email     string
	QuotaUsed int64
	Quota     int64
	Vacation  string
}

// MailPanelStore is the tenant-aware persistence boundary for panel pages.
// Every method receives Principal so implementations can enforce identity and
// OrgID ownership in the query layer, including when the caller is an admin.
type MailPanelStore interface {
	ListOrganizations(context.Context, Principal) ([]OrganizationView, error)
	CreateOrganization(context.Context, Principal, string, string) error
	GetOrganization(context.Context, Principal, string) (OrganizationView, error)
	ListDomains(context.Context, Principal, int64) ([]DomainView, error)
	CreateDomain(context.Context, Principal, int64, string, string) error
	GetDomain(context.Context, Principal, int64, int64) (DomainView, error)
	UpdateDomain(context.Context, Principal, int64, int64, string, string) error
	DeleteDomain(context.Context, Principal, int64, int64) error
	ListAliases(context.Context, Principal, int64, int64) ([]AliasView, error)
	CreateAlias(context.Context, Principal, int64, int64, string, string) error
	UpdateAlias(context.Context, Principal, int64, int64, int64, string, string) error
	DeleteAlias(context.Context, Principal, int64, int64) error
	ListMailboxes(context.Context, Principal, int64) ([]MailboxView, error)
	ListManagedMailboxes(context.Context, Principal, int64) ([]ManagedMailboxView, error)
	GetManagedMailbox(context.Context, Principal, int64, int64) (ManagedMailboxView, error)
	CreateManagedMailbox(context.Context, Principal, int64, int64, string, string, string, int64, bool) error
	UpdateManagedMailbox(context.Context, Principal, int64, int64, int64, string, string, string, int64, bool) error
	DeleteManagedMailbox(context.Context, Principal, int64, int64) error
	ListOrganizationMembers(context.Context, Principal, int64) ([]OrganizationMemberView, error)
	GetOwnMailUser(context.Context, Principal) (MailUserView, error)
	UpdateOwnMailPassword(context.Context, Principal, string, string) error
	UpdateOwnVacation(context.Context, Principal, string) error
}
