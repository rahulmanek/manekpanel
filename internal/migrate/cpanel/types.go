package cpanel

import (
	"time"

	"github.com/rahulmanek/manekpanel/internal/mail/rules"
)

// SourceConnConfig defines SSH credentials and options for connecting read-only to a source cPanel/Maildir server.
type SourceConnConfig struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	AuthType      string `json:"auth_type"` // "password" or "key"
	Secret        string `json:"secret"`
	Passphrase    string `json:"passphrase,omitempty"`
	RoundcubeMode string `json:"roundcube_mode,omitempty"` // "auto", "sqlite", "mysql", "none"
}

// DiscoveredServer holds the full inventory scanned read-only from the source cPanel/Maildir VPS.
type DiscoveredServer struct {
	Hostname         string             `json:"hostname"`
	CPanelVersion    string             `json:"cpanel_version"`
	RoundcubeBackend string             `json:"roundcube_backend"` // "sqlite", "mysql", "mixed", "none"
	Domains          []DiscoveredDomain `json:"domains"`
	Warnings         []string           `json:"warnings,omitempty"`
}

// DiscoveredDomain describes one domain discovered on cPanel along with its mailboxes and aliases.
type DiscoveredDomain struct {
	DomainName    string              `json:"domain_name"`
	CPanelUser    string              `json:"cpanel_user"`
	DomainType    string              `json:"domain_type"` // "main", "addon", "sub", "parked", "unknown"
	HomeDir       string              `json:"home_dir"`
	MailRouting   string              `json:"mail_routing"` // "local" or "remote"
	IsSuspended   bool                `json:"is_suspended"`
	CatchAllEmail string              `json:"catch_all_email"`
	Aliases       []DiscoveredAlias   `json:"aliases"`
	Mailboxes     []DiscoveredMailbox `json:"mailboxes"`
	Warnings      []string            `json:"warnings,omitempty"`
}

// DiscoveredAlias describes one forwarder/alias or domain-level alias entry from /etc/valiases.
type DiscoveredAlias struct {
	SourceEmail  string   `json:"source_email"`
	Destinations []string `json:"destinations"`
	Type         string   `json:"type"` // "forwarder", "blackhole", "fail", "pipe_ignored"
	RawTarget    string   `json:"raw_target,omitempty"`
}

// DiscoveredMailbox holds all metadata, Roundcube data, and Maildir counts for one email account.
type DiscoveredMailbox struct {
	Email         string              `json:"email"`
	LocalPart     string              `json:"local_part"`
	DomainName    string              `json:"domain_name"`
	CPanelUser    string              `json:"cpanel_user"`
	MaildirPath   string              `json:"maildir_path"`
	ShadowHash    string              `json:"-"` // never serialize shadow hashes into JSON discovery blobs
	IsLocked      bool                `json:"is_locked"`
	QuotaBytes    int64               `json:"quota_bytes"`
	Autoresponder AutoresponderConfig `json:"autoresponder"`
	Filters       []ConvertedFilter   `json:"filters"`
	Identities    []RoundcubeIdentity `json:"identities"`
	Contacts      []RoundcubeContact  `json:"contacts"`
	Folders       []MaildirFolder     `json:"folders"`
	SourceMsgs    int                 `json:"source_msgs"`
	SourceBytes   int64               `json:"source_bytes"`
	Warnings      []string            `json:"warnings,omitempty"`
}

// AutoresponderConfig represents an active or configured cPanel vacation autoresponder.
type AutoresponderConfig struct {
	Enabled   bool   `json:"enabled"`
	Subject   string `json:"subject"`
	Body      string `json:"body"`
	StartUnix int64  `json:"start_unix,omitempty"`
	StopUnix  int64  `json:"stop_unix,omitempty"`
}

// ConvertedFilter describes a cPanel Exim/UI filter converted (or flagged if unsupported) for ManekPanel rules.
type ConvertedFilter struct {
	Name       string            `json:"name"`
	Supported  bool              `json:"supported"`
	Warning    string            `json:"warning,omitempty"`
	Direction  string            `json:"direction"`
	MatchMode  string            `json:"match_mode"`
	Conditions []rules.Condition `json:"conditions"`
	Actions    []rules.Action    `json:"actions"`
}

// RoundcubeIdentity captures a Roundcube user identity (display name, reply-to, bcc, signature).
type RoundcubeIdentity struct {
	Name          string `json:"name"`
	Email         string `json:"email"`
	ReplyTo       string `json:"reply_to"`
	Bcc           string `json:"bcc"`
	Signature     string `json:"signature"`
	HTMLSignature bool   `json:"html_signature"`
	IsStandard    bool   `json:"is_standard"`
}

// ContactTypedVal represents a typed email or phone value (e.g. type="work", value="...").
type ContactTypedVal struct {
	Type  string `json:"type,omitempty"`
	Value string `json:"value"`
}

// RoundcubeContact captures a Roundcube address book contact plus its group memberships.
type RoundcubeContact struct {
	UID          string            `json:"uid"`
	FullName     string            `json:"full_name"`
	FirstName    string            `json:"first_name"`
	LastName     string            `json:"last_name"`
	MiddleName   string            `json:"middle_name,omitempty"`
	Nickname     string            `json:"nickname,omitempty"`
	Organization string            `json:"organization,omitempty"`
	Title        string            `json:"title,omitempty"`
	Emails       []ContactTypedVal `json:"emails"`
	Phones       []ContactTypedVal `json:"phones,omitempty"`
	Websites     []string          `json:"websites,omitempty"`
	Notes        string            `json:"notes,omitempty"`
	Groups       []string          `json:"groups,omitempty"`
	RawVCard     string            `json:"raw_vcard,omitempty"`
}

// MaildirFolder represents a discovered Dovecot Maildir folder mapped to its canonical Stalwart target folder.
type MaildirFolder struct {
	MaildirRel string `json:"maildir_rel"` // "" for INBOX, ".Sent", etc.
	IMAPName   string `json:"imap_name"`   // Normalized role/name before Stalwart mapping
	Role       string `json:"role"`        // "inbox", "sent", "drafts", "trash", "junk", "archive", "custom"
	MsgCount   int    `json:"msg_count"`
	SizeBytes  int64  `json:"size_bytes"`
}

// FolderParity compares discovered source folder count against verified Stalwart mailbox folder count.
type FolderParity struct {
	SourceFolder string `json:"source_folder"`
	TargetFolder string `json:"target_folder"`
	Role         string `json:"role"`
	SourceCount  int    `json:"source_count"`
	TargetCount  int    `json:"target_count"`
	Matched      bool   `json:"matched"`
}

// DNSStatusReport captures external DNS verification results for one migrated domain.
type DNSStatusReport struct {
	Domain        string    `json:"domain"`
	CheckedAt     time.Time `json:"checked_at"`
	ExpectedHost  string    `json:"expected_host"`
	ExpectedIP    string    `json:"expected_ip,omitempty"`
	ActualMX      []string  `json:"actual_mx"`
	MXMatches     bool      `json:"mx_matches"`
	HasSPF        bool      `json:"has_spf"`
	SPFValid      bool      `json:"spf_valid"`
	HasDKIM       bool      `json:"has_dkim"`
	DKIMValid     bool      `json:"dkim_valid"`
	HasDMARC      bool      `json:"has_dmarc"`
	DMARCValid    bool      `json:"dmarc_valid"`
	DMARCPolicy   string    `json:"dmarc_policy,omitempty"`
	HasTLSRPT     bool      `json:"has_tlsrpt,omitempty"`
	HasMTASTS     bool      `json:"has_mta_sts,omitempty"`
	SPFRecord     string    `json:"spf_record,omitempty"`
	DKIMRecord    string    `json:"dkim_record,omitempty"`
	DMARCRecord   string    `json:"dmarc_record,omitempty"`
	TLSRPTRecord  string    `json:"tlsrpt_record,omitempty"`
	MTASTSRecord  string    `json:"mta_sts_record,omitempty"`
	SPFIssues     []string  `json:"spf_issues,omitempty"`
	DKIMIssues    []string  `json:"dkim_issues,omitempty"`
	DMARCWarnings []string  `json:"dmarc_warnings,omitempty"`
}
