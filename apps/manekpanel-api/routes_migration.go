package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/migrate/cpanel"
)

type MigrationRunDTO struct {
	ID                  string          `json:"id"`
	SourceHost          string          `json:"source_host"`
	SourcePort          int32           `json:"source_port"`
	SourceUser          string          `json:"source_user"`
	AuthType            string          `json:"auth_type"`
	RoundcubeMode       string          `json:"roundcube_mode"`
	HasSSHCredentials   bool            `json:"has_ssh_credentials"`
	Status              string          `json:"status"`
	CurrentStep         string          `json:"current_step"`
	TotalDomains        int32           `json:"total_domains"`
	SelectedDomains     int32           `json:"selected_domains"`
	TotalMailboxes      int32           `json:"total_mailboxes"`
	SelectedMailboxes   int32           `json:"selected_mailboxes"`
	CompletedMailboxes  int32           `json:"completed_mailboxes"`
	FailedMailboxes     int32           `json:"failed_mailboxes"`
	TotalSourceMessages int64           `json:"total_source_messages"`
	SyncedMessages      int64           `json:"synced_messages"`
	TotalSourceBytes    int64           `json:"total_source_bytes"`
	DiscoverySummary    json.RawMessage `json:"discovery_summary"`
	ErrorText           string          `json:"error_text,omitempty"`
	StartedAt           string          `json:"started_at,omitempty"`
	FinishedAt          string          `json:"finished_at,omitempty"`
	FinalizedAt         string          `json:"finalized_at,omitempty"`
	CreatedAt           string          `json:"created_at"`
}

type MigrationDomainDTO struct {
	ID             string                     `json:"id"`
	RunID          string                     `json:"run_id"`
	DomainName     string                     `json:"domain_name"`
	CPanelUser     string                     `json:"cpanel_user"`
	DomainType     string                     `json:"domain_type"`
	MailRouting    string                     `json:"mail_routing"`
	IsSuspended    bool                       `json:"is_suspended"`
	Selected       bool                       `json:"selected"`
	Scanned        bool                       `json:"scanned"`
	OutboundMode   string                     `json:"outbound_mode"`
	RelayProfileID string                     `json:"relay_profile_id,omitempty"`
	LocalDomainID  string                     `json:"local_domain_id,omitempty"`
	CatchAllEmail  string                     `json:"catch_all_email"`
	Aliases        []cpanel.DiscoveredAlias   `json:"aliases"`
	MailboxCount   int32                      `json:"mailbox_count"`
	AliasCount     int32                      `json:"alias_count"`
	Warnings       []string                   `json:"warnings"`
	DNSVerified    bool                       `json:"dns_verified"`
	DNSCheck       json.RawMessage            `json:"dns_check"`
	RecommendedDNS []cloudflare.DesiredRecord `json:"recommended_dns"`
	Status         string                     `json:"status"`
	LastError      string                     `json:"last_error,omitempty"`
}

type MigrationMailboxDTO struct {
	ID                 string                 `json:"id"`
	RunID              string                 `json:"run_id"`
	MigrationDomainID  string                 `json:"migration_domain_id"`
	Email              string                 `json:"email"`
	DomainName         string                 `json:"domain_name"`
	IsLockedInCPanel   bool                   `json:"is_locked_in_cpanel"`
	Selected           bool                   `json:"selected"`
	OutboundMode       string                 `json:"outbound_mode"`
	RelayProfileID     string                 `json:"relay_profile_id,omitempty"`
	QuotaBytes         int64                  `json:"quota_bytes"`
	LocalMailboxID     string                 `json:"local_mailbox_id,omitempty"`
	Autoresponder      json.RawMessage        `json:"autoresponder"`
	FiltersCount       int                    `json:"filters_count"`
	IdentitiesCount    int                    `json:"identities_count"`
	SignaturesCount    int                    `json:"signatures_count"`
	ContactsCount      int                    `json:"contacts_count"`
	SourceFolders      []cpanel.MaildirFolder `json:"source_folders"`
	SourceMsgCount     int32                  `json:"source_msg_count"`
	SourceSizeBytes    int64                  `json:"source_size_bytes"`
	TargetMsgCount     int32                  `json:"target_msg_count"`
	SyncedMsgCount     int32                  `json:"synced_msg_count"`
	SkippedMsgCount    int32                  `json:"skipped_msg_count"`
	FailedMsgCount     int32                  `json:"failed_msg_count"`
	ContactsImported   int32                  `json:"contacts_imported"`
	IdentitiesImported int32                  `json:"identities_imported"`
	FiltersImported    int32                  `json:"filters_imported"`
	FolderParity       []cpanel.FolderParity  `json:"folder_parity"`
	Warnings           []string               `json:"warnings"`
	Status             string                 `json:"status"`
	CurrentStep        string                 `json:"current_step"`
	LastError          string                 `json:"last_error,omitempty"`
	LastSyncedAt       string                 `json:"last_synced_at,omitempty"`
	DeltaSynced        *int32                 `json:"delta_synced,omitempty"`
}

func formatPgTS(ts pgtype.Timestamptz) string {
	if !ts.Valid {
		return ""
	}
	return ts.Time.UTC().Format(time.RFC3339)
}

func toMigrationRunDTO(r db.MigrationRun) MigrationRunDTO {
	summary := r.DiscoverySummaryJson
	if len(summary) == 0 {
		summary = json.RawMessage(`{}`)
	}
	return MigrationRunDTO{
		ID:                  r.ID.String(),
		SourceHost:          r.SourceHost,
		SourcePort:          r.SourcePort,
		SourceUser:          r.SourceUser,
		AuthType:            r.AuthType,
		RoundcubeMode:       r.RoundcubeMode,
		HasSSHCredentials:   len(r.SshSecretEnc) > 0,
		Status:              r.Status,
		CurrentStep:         r.CurrentStep,
		TotalDomains:        r.TotalDomains,
		SelectedDomains:     r.SelectedDomains,
		TotalMailboxes:      r.TotalMailboxes,
		SelectedMailboxes:   r.SelectedMailboxes,
		CompletedMailboxes:  r.CompletedMailboxes,
		FailedMailboxes:     r.FailedMailboxes,
		TotalSourceMessages: r.TotalSourceMessages,
		SyncedMessages:      r.SyncedMessages,
		TotalSourceBytes:    r.TotalSourceBytes,
		DiscoverySummary:    summary,
		ErrorText:           r.ErrorText,
		StartedAt:           formatPgTS(r.StartedAt),
		FinishedAt:          formatPgTS(r.FinishedAt),
		FinalizedAt:         formatPgTS(r.FinalizedAt),
		CreatedAt:           r.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func (s *server) ensureMigrationDomainDKIM(ctx context.Context, d *db.MigrationDomain, allowGenerate bool) (string, string) {
	defaultSel := s.effectiveDKIMSelector(ctx)
	if p := db.FromPgUUID(d.LocalDomainID); p != nil {
		if ld, err := s.store.Q.GetDomain(ctx, *p); err == nil && ld.DkimPublic != "" {
			return firstNonEmptyStr(ld.DkimSelector, defaultSel), ld.DkimPublic
		}
	}
	if ld, err := s.store.Q.GetDomainByName(ctx, d.DomainName); err == nil && !ld.DeletedAt.Valid && ld.DkimPublic != "" {
		return firstNonEmptyStr(ld.DkimSelector, defaultSel), ld.DkimPublic
	}
	if d.DkimPublic != "" && len(d.DkimPrivateEnc) > 0 {
		return firstNonEmptyStr(d.DkimSelector, defaultSel), d.DkimPublic
	}
	if !allowGenerate {
		return firstNonEmptyStr(d.DkimSelector, defaultSel), ""
	}
	privPEM, pubTXT, err := cloudflare.GenerateDKIMKeypair()
	if err != nil {
		return defaultSel, ""
	}
	encPriv, eErr := s.box.Encrypt([]byte(privPEM))
	if eErr != nil {
		return defaultSel, ""
	}
	sel := defaultSel
	if err := s.store.Q.UpdateMigrationDomainDKIM(ctx, db.UpdateMigrationDomainDKIMParams{
		ID:             d.ID,
		DkimSelector:   sel,
		DkimPrivateEnc: encPriv,
		DkimPublic:     pubTXT,
	}); err == nil {
		d.DkimSelector = sel
		d.DkimPrivateEnc = encPriv
		d.DkimPublic = pubTXT
	}
	return sel, pubTXT
}

func (s *server) toMigrationDomainDTO(ctx context.Context, d db.MigrationDomain, mailHost, serverIP string) MigrationDomainDTO {
	var aliases []cpanel.DiscoveredAlias
	_ = json.Unmarshal(d.AliasesJson, &aliases)
	if aliases == nil {
		aliases = []cpanel.DiscoveredAlias{}
	}
	var warns []string
	_ = json.Unmarshal(d.WarningsJson, &warns)
	if warns == nil {
		warns = []string{}
	}
	var relayID, localID string
	if p := db.FromPgUUID(d.RelayProfileID); p != nil {
		relayID = p.String()
	}
	dkimSel, dkimPub := s.ensureMigrationDomainDKIM(ctx, &d, d.Scanned)
	mtaSts := false
	includeBrevo := d.OutboundMode == "relay"
	if p := db.FromPgUUID(d.LocalDomainID); p != nil {
		localID = p.String()
		if ld, err := s.store.Q.GetDomain(ctx, *p); err == nil {
			mtaSts = ld.MtaStsEnabled
		}
		if s.domainUsesBrevo(ctx, *p) {
			includeBrevo = true
		}
	}
	dnsChk := d.DnsCheckJson
	if len(dnsChk) == 0 {
		dnsChk = json.RawMessage(`{}`)
	}
	recDNS := cloudflare.BuildRequiredRecords(d.DomainName, mailHost, serverIP, dkimSel, dkimPub, includeBrevo, mtaSts)

	return MigrationDomainDTO{
		ID:             d.ID.String(),
		RunID:          d.RunID.String(),
		DomainName:     d.DomainName,
		CPanelUser:     d.CpanelUser,
		DomainType:     d.DomainType,
		MailRouting:    d.MailRouting,
		IsSuspended:    d.IsSuspended,
		Selected:       d.Selected,
		Scanned:        d.Scanned,
		OutboundMode:   d.OutboundMode,
		RelayProfileID: relayID,
		LocalDomainID:  localID,
		CatchAllEmail:  d.CatchAllEmail,
		Aliases:        aliases,
		MailboxCount:   d.MailboxCount,
		AliasCount:     d.AliasCount,
		Warnings:       warns,
		DNSVerified:    d.DnsVerified,
		DNSCheck:       dnsChk,
		RecommendedDNS: recDNS,
		Status:         d.Status,
		LastError:      d.LastError,
	}
}

func toMigrationMailboxDTO(m db.MigrationMailbox) MigrationMailboxDTO {
	var relayID, localID string
	if p := db.FromPgUUID(m.RelayProfileID); p != nil {
		relayID = p.String()
	}
	if p := db.FromPgUUID(m.LocalMailboxID); p != nil {
		localID = p.String()
	}
	var folders []cpanel.MaildirFolder
	_ = json.Unmarshal(m.SourceFoldersJson, &folders)
	if folders == nil {
		folders = []cpanel.MaildirFolder{}
	}
	var parity []cpanel.FolderParity
	_ = json.Unmarshal(m.FolderParityJson, &parity)
	if parity == nil {
		parity = []cpanel.FolderParity{}
	}
	var warns []string
	_ = json.Unmarshal(m.WarningsJson, &warns)
	if warns == nil {
		warns = []string{}
	}
	var flts []cpanel.ConvertedFilter
	_ = json.Unmarshal(m.FiltersJson, &flts)
	var idns []cpanel.RoundcubeIdentity
	_ = json.Unmarshal(m.IdentitiesJson, &idns)
	var cnts []cpanel.RoundcubeContact
	_ = json.Unmarshal(m.ContactsJson, &cnts)

	ar := m.AutoresponderJson
	if len(ar) == 0 {
		ar = json.RawMessage(`{}`)
	}

	return MigrationMailboxDTO{
		ID:                 m.ID.String(),
		RunID:              m.RunID.String(),
		MigrationDomainID:  m.MigrationDomainID.String(),
		Email:              m.Email,
		DomainName:         m.DomainName,
		IsLockedInCPanel:   m.IsLockedInCpanel,
		Selected:           m.Selected,
		OutboundMode:       m.OutboundMode,
		RelayProfileID:     relayID,
		QuotaBytes:         m.QuotaBytes,
		LocalMailboxID:     localID,
		Autoresponder:      ar,
		FiltersCount:       len(flts),
		IdentitiesCount:    len(idns),
		SignaturesCount:    cpanel.CountSignatures(idns),
		ContactsCount:      len(cnts),
		SourceFolders:      folders,
		SourceMsgCount:     m.SourceMsgCount,
		SourceSizeBytes:    m.SourceSizeBytes,
		TargetMsgCount:     m.TargetMsgCount,
		SyncedMsgCount:     m.SyncedMsgCount,
		SkippedMsgCount:    m.SkippedMsgCount,
		FailedMsgCount:     m.FailedMsgCount,
		ContactsImported:   m.ContactsImported,
		IdentitiesImported: m.IdentitiesImported,
		FiltersImported:    m.FiltersImported,
		FolderParity:       parity,
		Warnings:           warns,
		Status:             m.Status,
		CurrentStep:        m.CurrentStep,
		LastError:          m.LastError,
		LastSyncedAt:       formatPgTS(m.LastSyncedAt),
	}
}

func (s *server) migrationEngine(tenantID uuid.UUID) *cpanel.Engine {
	if s.migTelemetry == nil {
		s.migTelemetry = cpanel.NewTelemetryStore()
	}
	return &cpanel.Engine{
		Store:       s.store,
		Box:         s.box,
		Stalwart:    s.stalwart,
		TenantID:    tenantID,
		SyncRouting: s.syncStalwartOutboundRouting,
		Broadcast:   s.broadcastEvent,
		Telemetry:   s.migTelemetry,
	}
}

func (s *server) cachedServerMailIdentity(ctx context.Context, mailHost string) cloudflare.ServerMailIdentity {
	s.idCacheMu.Lock()
	cached := s.idCacheVal
	fresh := s.idCacheHost == mailHost && !s.idCacheAt.IsZero() && time.Since(s.idCacheAt) < 30*time.Second
	s.idCacheMu.Unlock()
	if fresh {
		return cached
	}
	idCtx, cancelID := context.WithTimeout(ctx, 3*time.Second)
	defer cancelID()
	val := cloudflare.CheckServerMailIdentity(idCtx, mailHost)
	s.idCacheMu.Lock()
	s.idCacheHost = mailHost
	s.idCacheVal = val
	s.idCacheAt = time.Now()
	s.idCacheMu.Unlock()
	return val
}

func (s *server) launchMigrationRun(run db.MigrationRun, isDelta bool) {
	baseCtx := s.appCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(baseCtx, 6*time.Hour)

	s.migMu.Lock()
	if prevCancel, exists := s.migActive[run.ID]; exists && prevCancel != nil {
		prevCancel()
	}
	s.migActive[run.ID] = cancel
	s.migMu.Unlock()

	eng := s.migrationEngine(run.TenantID)
	go func() {
		defer func() {
			cancel()
			s.migMu.Lock()
			delete(s.migActive, run.ID)
			s.migMu.Unlock()
		}()
		if err := eng.ExecuteRun(runCtx, run.ID, isDelta); err != nil {
			log.Printf("migration run %s finished with error: %v", run.ID, err)
		}
		// Refresh live DNS checks for all migrated domains so Mail Overview immediately flags missing Cloudflare records.
		if domRows, err := s.store.Q.ListMigrationDomains(runCtx, run.ID); err == nil {
			for _, d := range domRows {
				if localID := db.FromPgUUID(d.LocalDomainID); localID != nil {
					if dom, gErr := s.store.Q.GetDomain(runCtx, *localID); gErr == nil && !dom.DeletedAt.Valid {
						vCtx, vCancel := context.WithTimeout(runCtx, 12*time.Second)
						_ = s.verifyAndSaveDomainDNS(vCtx, dom, "")
						vCancel()
					}
				}
			}
		}
	}()
}

func (s *server) registerMigrationRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/migrations",
		Summary:     "List cPanel migration runs",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body struct {
			Items []MigrationRunDTO `json:"items"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		var rows []db.MigrationRun
		if u.isGlobalAdmin() {
			rows, err = s.store.Q.ListMigrationRuns(ctx, 25)
		} else {
			rows, err = s.store.Q.ListMigrationRunsByTenant(ctx, db.ListMigrationRunsByTenantParams{
				TenantID: u.TenantID,
				Limit:    25,
			})
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		items := make([]MigrationRunDTO, 0, len(rows))
		for _, r := range rows {
			items = append(items, toMigrationRunDTO(r))
		}
		return &struct {
			Body struct {
				Items []MigrationRunDTO `json:"items"`
			}
		}{
			Body: struct {
				Items []MigrationRunDTO `json:"items"`
			}{Items: items},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-discover",
		Method:      http.MethodPost,
		Path:        "/api/v1/migrations/discover",
		Summary:     "Connect read-only over SSH to source cPanel/Maildir VPS and list domains",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Host                  string `json:"host" minLength:"1"`
			Port                  int    `json:"port,omitempty" default:"22"`
			User                  string `json:"user,omitempty" default:"root"`
			AuthType              string `json:"auth_type,omitempty" enum:"password,key" default:"password"`
			Secret                string `json:"secret" minLength:"1"`
			Passphrase            string `json:"passphrase,omitempty"`
			RoundcubeMode         string `json:"roundcube_mode,omitempty" enum:"auto,sqlite,mysql,none" default:"auto"`
			DefaultOutboundMode   string `json:"default_outbound_mode,omitempty" enum:"direct,relay" default:"direct"`
			DefaultRelayProfileID string `json:"default_relay_profile_id,omitempty"`
		}
	}) (*struct {
		Body struct {
			Run       MigrationRunDTO       `json:"run"`
			Domains   []MigrationDomainDTO  `json:"domains"`
			Mailboxes []MigrationMailboxDTO `json:"mailboxes"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		if s.box == nil {
			return nil, huma.Error500InternalServerError("encryption box unavailable")
		}

		outMode := strings.TrimSpace(in.Body.DefaultOutboundMode)
		if outMode != "relay" {
			outMode = "direct"
		}
		var defaultRelayPg pgtype.UUID
		if outMode == "relay" {
			rid, rErr := uuid.Parse(strings.TrimSpace(in.Body.DefaultRelayProfileID))
			if rErr != nil {
				return nil, huma.Error400BadRequest("default_relay_profile_id required when default_outbound_mode=relay")
			}
			defaultRelayPg = pgtype.UUID{Bytes: rid, Valid: true}
		}

		port := in.Body.Port
		if port <= 0 {
			port = 22
		}
		user := strings.TrimSpace(in.Body.User)
		if user == "" {
			user = "root"
		}
		authType := in.Body.AuthType
		if authType != "key" {
			authType = "password"
		}
		secretVal := strings.TrimRight(in.Body.Secret, "\r\n")
		rcMode := in.Body.RoundcubeMode
		if rcMode == "" {
			rcMode = "auto"
		}

		preCtx, preCancel := context.WithTimeout(ctx, 25*time.Second)
		defer preCancel()

		sshCli, pre, err := cpanel.PreflightDiscover(preCtx, cpanel.SourceConnConfig{
			Host:          strings.TrimSpace(in.Body.Host),
			Port:          port,
			User:          user,
			AuthType:      authType,
			Secret:        secretVal,
			Passphrase:    in.Body.Passphrase,
			RoundcubeMode: rcMode,
		})
		if err != nil {
			return nil, huma.Error400BadRequest("cPanel SSH preflight failed: " + err.Error())
		}

		encSecret, err := s.box.Encrypt([]byte(secretVal))
		if err != nil {
			sshCli.Close()
			return nil, huma.Error500InternalServerError("encrypt ssh secret")
		}
		var encPass []byte
		if strings.TrimSpace(in.Body.Passphrase) != "" {
			encPass, _ = s.box.Encrypt([]byte(in.Body.Passphrase))
		}

		totalDoms := len(pre.Seeds)
		initSummary, _ := json.Marshal(map[string]any{
			"hostname":          pre.Hostname,
			"cpanel_version":    pre.CPanelVersion,
			"roundcube_backend": "on-demand",
			"scanned_domains":   0,
			"total_aliases":     0,
			"total_contacts":    0,
		})

		runRow, err := s.store.Q.CreateMigrationRun(ctx, db.CreateMigrationRunParams{
			TenantID:             u.TenantID,
			SourceHost:           strings.TrimSpace(in.Body.Host),
			SourcePort:           int32(port),
			SourceUser:           user,
			AuthType:             authType,
			SshSecretEnc:         encSecret,
			SshPassphraseEnc:     encPass,
			RoundcubeMode:        rcMode,
			Status:               "discovered",
			CurrentStep:          fmt.Sprintf("Connected (%s) · %d domains listed — pick a domain to inspect & migrate", pre.Hostname, totalDoms),
			TotalDomains:         int32(totalDoms),
			SelectedDomains:      0,
			TotalMailboxes:       0,
			SelectedMailboxes:    0,
			TotalSourceMessages:  0,
			TotalSourceBytes:     0,
			DiscoverySummaryJson: initSummary,
		})
		if err != nil {
			sshCli.Close()
			return nil, huma.Error500InternalServerError(err.Error())
		}
		// Fast lightweight domain list ONLY (zero Maildir/Roundcube load, all unselected by default)
		sshCli.Close()

		mailHost := s.effectiveHostname(ctx)
		serverIP := s.effectiveServerIP(ctx, mailHost)
		domDTOs := make([]MigrationDomainDTO, 0, len(pre.Seeds))
		for _, sd := range pre.Seeds {
			warns := []string{}
			if sd.MailRouting == "remote" {
				warns = append(warns, "Marked under /etc/remotedomains in cPanel (MX pointed elsewhere)")
			}
			if sd.IsSuspended {
				warns = append(warns, "cPanel account "+sd.CPanelUser+" is suspended")
			}
			warnsJSON, _ := json.Marshal(warns)
			domRow, insErr := s.store.Q.CreateMigrationDomain(ctx, db.CreateMigrationDomainParams{
				RunID:          runRow.ID,
				DomainName:     sd.DomainName,
				CpanelUser:     sd.CPanelUser,
				DomainType:     sd.DomainType,
				HomeDir:        sd.HomeDir,
				MailRouting:    sd.MailRouting,
				IsSuspended:    sd.IsSuspended,
				Selected:       false,
				Scanned:        false,
				OutboundMode:   outMode,
				RelayProfileID: defaultRelayPg,
				CatchAllEmail:  "",
				AliasesJson:    json.RawMessage(`[]`),
				MailboxCount:   0,
				AliasCount:     0,
				WarningsJson:   warnsJSON,
				Status:         "pending",
			})
			if insErr == nil {
				domDTOs = append(domDTOs, s.toMigrationDomainDTO(ctx, domRow, mailHost, serverIP))
			}
		}

		s.audit(ctx, &u.ID, "migration.discover", "migration_run", runRow.ID.String(), map[string]any{
			"source_host":  runRow.SourceHost,
			"domains_seed": totalDoms,
		})

		return &struct {
			Body struct {
				Run       MigrationRunDTO       `json:"run"`
				Domains   []MigrationDomainDTO  `json:"domains"`
				Mailboxes []MigrationMailboxDTO `json:"mailboxes"`
			}
		}{
			Body: struct {
				Run       MigrationRunDTO       `json:"run"`
				Domains   []MigrationDomainDTO  `json:"domains"`
				Mailboxes []MigrationMailboxDTO `json:"mailboxes"`
			}{
				Run:       toMigrationRunDTO(runRow),
				Domains:   domDTOs,
				Mailboxes: []MigrationMailboxDTO{},
			},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/migrations/{id}",
		Summary:     "Get migration run details, folder parity report, and DNS records",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Run            MigrationRunDTO               `json:"run"`
			Domains        []MigrationDomainDTO          `json:"domains"`
			Mailboxes      []MigrationMailboxDTO         `json:"mailboxes"`
			ServerIdentity cloudflare.ServerMailIdentity `json:"server_identity"`
			Live           *cpanel.LiveTelemetry         `json:"live,omitempty"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		runRow, err := s.store.Q.GetMigrationRun(ctx, id)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, runRow.TenantID); err != nil {
			return nil, err
		}
		domRows, err := s.store.Q.ListMigrationDomains(ctx, id)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		mbRows, err := s.store.Q.ListMigrationMailboxesByRun(ctx, id)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		mailHost := s.effectiveHostname(ctx)
		serverID := s.cachedServerMailIdentity(ctx, mailHost)
		serverIP := firstNonEmptyStr(serverID.IPv4, s.effectiveServerIP(ctx, mailHost))
		doms := make([]MigrationDomainDTO, 0, len(domRows))
		for _, d := range domRows {
			doms = append(doms, s.toMigrationDomainDTO(ctx, d, mailHost, serverIP))
		}
		mbs := make([]MigrationMailboxDTO, 0, len(mbRows))
		for _, m := range mbRows {
			mbs = append(mbs, toMigrationMailboxDTO(m))
		}
		var liveSnap *cpanel.LiveTelemetry
		if s.migTelemetry != nil {
			liveSnap = s.migTelemetry.Snapshot(id)
		}
		return &struct {
			Body struct {
				Run            MigrationRunDTO               `json:"run"`
				Domains        []MigrationDomainDTO          `json:"domains"`
				Mailboxes      []MigrationMailboxDTO         `json:"mailboxes"`
				ServerIdentity cloudflare.ServerMailIdentity `json:"server_identity"`
				Live           *cpanel.LiveTelemetry         `json:"live,omitempty"`
			}
		}{
			Body: struct {
				Run            MigrationRunDTO               `json:"run"`
				Domains        []MigrationDomainDTO          `json:"domains"`
				Mailboxes      []MigrationMailboxDTO         `json:"mailboxes"`
				ServerIdentity cloudflare.ServerMailIdentity `json:"server_identity"`
				Live           *cpanel.LiveTelemetry         `json:"live,omitempty"`
			}{
				Run:            toMigrationRunDTO(runRow),
				Domains:        doms,
				Mailboxes:      mbs,
				ServerIdentity: serverID,
				Live:           liveSnap,
			},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-plan-update",
		Method:      http.MethodPatch,
		Path:        "/api/v1/migrations/{id}/plan",
		Summary:     "Update selected domains/mailboxes and per-domain or per-mailbox Direct vs Relay routing",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Domains []struct {
				ID               string `json:"id"`
				Selected         bool   `json:"selected"`
				OutboundMode     string `json:"outbound_mode" enum:"direct,relay"`
				RelayProfileID   string `json:"relay_profile_id,omitempty"`
				ApplyToMailboxes bool   `json:"apply_to_mailboxes,omitempty"`
			} `json:"domains,omitempty"`
			Mailboxes []struct {
				ID             string `json:"id"`
				Selected       bool   `json:"selected"`
				OutboundMode   string `json:"outbound_mode" enum:"direct,relay"`
				RelayProfileID string `json:"relay_profile_id,omitempty"`
			} `json:"mailboxes,omitempty"`
		}
	}) (*struct {
		Body MigrationRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		runID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		runRow, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, runRow.TenantID); err != nil {
			return nil, err
		}

		for _, d := range in.Body.Domains {
			did, pErr := uuid.Parse(d.ID)
			if pErr != nil {
				continue
			}
			var relayPg pgtype.UUID
			mode := d.OutboundMode
			if mode == "relay" {
				if rid, rErr := uuid.Parse(strings.TrimSpace(d.RelayProfileID)); rErr == nil {
					relayPg = pgtype.UUID{Bytes: rid, Valid: true}
				} else {
					return nil, huma.Error400BadRequest("relay_profile_id required when outbound_mode=relay")
				}
			} else {
				mode = "direct"
			}
			_ = s.store.Q.UpdateMigrationDomainPlan(ctx, db.UpdateMigrationDomainPlanParams{
				ID:             did,
				Selected:       d.Selected,
				OutboundMode:   mode,
				RelayProfileID: relayPg,
			})
			if d.ApplyToMailboxes {
				_ = s.store.Q.UpdateMigrationMailboxRoutingByDomain(ctx, db.UpdateMigrationMailboxRoutingByDomainParams{
					MigrationDomainID: did,
					Selected:          d.Selected,
					OutboundMode:      mode,
					RelayProfileID:    relayPg,
				})
			}
		}

		for _, m := range in.Body.Mailboxes {
			mid, pErr := uuid.Parse(m.ID)
			if pErr != nil {
				continue
			}
			var relayPg pgtype.UUID
			mode := m.OutboundMode
			if mode == "relay" {
				if rid, rErr := uuid.Parse(strings.TrimSpace(m.RelayProfileID)); rErr == nil {
					relayPg = pgtype.UUID{Bytes: rid, Valid: true}
				} else {
					return nil, huma.Error400BadRequest("relay_profile_id required when outbound_mode=relay")
				}
			} else {
				mode = "direct"
			}
			_ = s.store.Q.UpdateMigrationMailboxPlan(ctx, db.UpdateMigrationMailboxPlanParams{
				ID:             mid,
				Selected:       m.Selected,
				OutboundMode:   mode,
				RelayProfileID: relayPg,
			})
		}

		s.recomputeRunCounts(ctx, runID)
		updated, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body MigrationRunDTO }{Body: toMigrationRunDTO(updated)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-scan-domains",
		Method:      http.MethodPost,
		Path:        "/api/v1/migrations/{id}/scan-domains",
		Summary:     "Scan the selected domains for Maildir counts, passwords, aliases, and Roundcube profiles",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			DomainIDs  []string `json:"domain_ids" minItems:"1"`
			AutoSelect bool     `json:"auto_select,omitempty" default:"true"`
		}
	}) (*struct {
		Body MigrationRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		runID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		run, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, run.TenantID); err != nil {
			return nil, err
		}
		if run.Status == "discovering" || run.Status == "running" || run.Status == "delta_running" {
			return nil, huma.Error409Conflict("another scan or migration operation is currently active")
		}
		if len(run.SshSecretEnc) == 0 || run.Status == "finalized" {
			return nil, huma.Error400BadRequest("source SSH credentials have been removed; reconnect the source server")
		}

		allDoms, err := s.store.Q.ListMigrationDomains(ctx, runID)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		wantSet := make(map[uuid.UUID]bool, len(in.Body.DomainIDs))
		for _, rawID := range in.Body.DomainIDs {
			if did, pErr := uuid.Parse(rawID); pErr == nil {
				wantSet[did] = true
			}
		}
		targetDoms := make([]db.MigrationDomain, 0, len(wantSet))
		seeds := make([]cpanel.DomainSeed, 0, len(wantSet))
		domByName := make(map[string]db.MigrationDomain, len(wantSet))
		for _, d := range allDoms {
			if !wantSet[d.ID] {
				continue
			}
			homeDir := d.HomeDir
			if homeDir == "" {
				homeDir = "/home/" + d.CpanelUser
			}
			targetDoms = append(targetDoms, d)
			domByName[d.DomainName] = d
			seeds = append(seeds, cpanel.DomainSeed{
				DomainName:  d.DomainName,
				CPanelUser:  d.CpanelUser,
				DomainType:  d.DomainType,
				HomeDir:     homeDir,
				MailRouting: d.MailRouting,
				IsSuspended: d.IsSuspended,
			})
		}
		if len(seeds) == 0 {
			return nil, huma.Error400BadRequest("no matching domains specified")
		}

		eng := s.migrationEngine(run.TenantID)
		sshCfg, err := eng.DecryptRunConn(run)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}

		_ = s.store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
			ID:                 runID,
			Status:             "discovering",
			CurrentStep:        fmt.Sprintf("Inspecting %d selected domain(s)...", len(seeds)),
			CompletedMailboxes: run.CompletedMailboxes,
			FailedMailboxes:    run.FailedMailboxes,
			SyncedMessages:     run.SyncedMessages,
		})
		if s.migTelemetry == nil {
			s.migTelemetry = cpanel.NewTelemetryStore()
		}
		s.migTelemetry.StartRun(runID, "inspect", int32(len(seeds)), 0, 0, 0)
		s.migTelemetry.SetPhase(runID, "inspecting", "Inspecting Source Domains", fmt.Sprintf("Connecting to %s:%d to inspect %d domain(s)...", sshCfg.Host, sshCfg.Port, len(seeds)))
		s.migTelemetry.AddEvent(runID, "info", "ssh", fmt.Sprintf("Inspecting %d selected domain(s) on %s", len(seeds), sshCfg.Host))

		baseCtx := s.appCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		scanCtx, cancel := context.WithTimeout(baseCtx, 15*time.Minute)
		s.migMu.Lock()
		s.migActive[runID] = cancel
		s.migMu.Unlock()

		prevStatus := run.Status
		if prevStatus == "discovering" || prevStatus == "failed" {
			prevStatus = "discovered"
		}

		go func() {
			defer func() {
				cancel()
				s.migMu.Lock()
				delete(s.migActive, runID)
				s.migMu.Unlock()
			}()

			sshCli, connErr := cpanel.ConnectSSH(scanCtx, sshCfg)
			if connErr != nil {
				s.migTelemetry.AddEvent(runID, "error", "ssh", connErr.Error())
				s.migTelemetry.FinishRun(runID, "failed", "SSH Inspect Failed", connErr.Error())
				_ = s.store.Q.UpdateMigrationRunStatus(context.Background(), db.UpdateMigrationRunStatusParams{
					ID:                 runID,
					Status:             prevStatus,
					CurrentStep:        "SSH inspect failed",
					CompletedMailboxes: run.CompletedMailboxes,
					FailedMailboxes:    run.FailedMailboxes,
					SyncedMessages:     run.SyncedMessages,
					ErrorText:          connErr.Error(),
				})
				return
			}
			defer sshCli.Close()
			s.migTelemetry.AddEvent(runID, "ok", "ssh", "SSH connection established — scanning Maildir, /etc shadow & Roundcube")

			var (
				cbMu                sync.Mutex
				inspectedMbs        int32
				inspectedMsgs       int64
				inspectedTargetMsgs int64
				inspectedBytes      int64
				unsyncedNewMsgs     int64
				migratedDomsScanned int
			)
			disc, sErr := cpanel.ScanSeedsWithProgress(scanCtx, sshCli, seeds, "", "", run.RoundcubeMode, func(doneCount, tot int, d cpanel.DiscoveredDomain) {
				cbMu.Lock()
				defer cbMu.Unlock()

				if scanCtx.Err() != nil {
					return
				}

				domRow, ok := domByName[d.DomainName]
				if !ok {
					return
				}
				if domRow.Status == "completed" {
					migratedDomsScanned++
				}
				mbsAdded, msgsAdded, targetAdded, bytesAdded, newAdded := s.persistScannedMigrationDomain(scanCtx, runID, &domRow, d, in.Body.AutoSelect)
				inspectedMbs += mbsAdded
				inspectedMsgs += msgsAdded
				inspectedTargetMsgs += targetAdded
				inspectedBytes += bytesAdded
				unsyncedNewMsgs += newAdded

				s.recomputeRunCounts(scanCtx, runID)
				s.migTelemetry.SetRunTotals(runID, int32(tot), inspectedMbs, inspectedMsgs, inspectedBytes)
				s.migTelemetry.UpdateAggregateProgress(runID, int32(doneCount), inspectedTargetMsgs, 0, 0, 0, "")
				stepTxt := fmt.Sprintf("Inspected %d/%d domain(s) (%s · %d mailbox(es), %d msgs)", doneCount, tot, d.DomainName, len(d.Mailboxes), inspectedMsgs)
				s.migTelemetry.SetDomainsProgress(runID, int32(doneCount), int32(tot), stepTxt)
				s.migTelemetry.AddEvent(runID, "ok", "domain", fmt.Sprintf("%s · %d mailbox(es), %d alias(es) scanned", d.DomainName, len(d.Mailboxes), len(d.Aliases)))
				_ = s.store.Q.UpdateMigrationRunStatus(scanCtx, db.UpdateMigrationRunStatusParams{
					ID:                 runID,
					Status:             "discovering",
					CurrentStep:        stepTxt,
					CompletedMailboxes: run.CompletedMailboxes,
					FailedMailboxes:    run.FailedMailboxes,
					SyncedMessages:     run.SyncedMessages,
				})
			})

			if sErr != nil {
				s.migTelemetry.AddEvent(runID, "error", "inspect", sErr.Error())
				s.migTelemetry.FinishRun(runID, "failed", "Domain Scan Interrupted", sErr.Error())
				_ = s.store.Q.UpdateMigrationRunStatus(context.Background(), db.UpdateMigrationRunStatusParams{
					ID:                 runID,
					Status:             prevStatus,
					CurrentStep:        "Domain scan interrupted",
					CompletedMailboxes: run.CompletedMailboxes,
					FailedMailboxes:    run.FailedMailboxes,
					SyncedMessages:     run.SyncedMessages,
					ErrorText:          sErr.Error(),
				})
				return
			}
			_ = disc
			s.recomputeRunCounts(context.Background(), runID)
			curRun, _ := s.store.Q.GetMigrationRun(context.Background(), runID)
			readyMsg := fmt.Sprintf("Inspected %d domain(s) · %d mailbox(es) · %d total msgs — ready to migrate", len(seeds), inspectedMbs, inspectedMsgs)
			if unsyncedNewMsgs > 0 {
				readyMsg = fmt.Sprintf("Re-inspected %d domain(s) · %d new message(s) found on cPanel (%d/%d synced) — run Delta Sync", len(seeds), unsyncedNewMsgs, inspectedTargetMsgs, inspectedMsgs)
			} else if migratedDomsScanned == len(seeds) && len(seeds) > 0 {
				readyMsg = fmt.Sprintf("Re-inspected %d domain(s) · all %d messages match cPanel (%d/%d)", len(seeds), inspectedMsgs, inspectedTargetMsgs, inspectedMsgs)
			}
			s.migTelemetry.SetRunTotals(runID, int32(len(seeds)), inspectedMbs, inspectedMsgs, inspectedBytes)
			s.migTelemetry.UpdateAggregateProgress(runID, int32(len(seeds)), inspectedTargetMsgs, 0, 0, 0, readyMsg)
			s.migTelemetry.AddEvent(runID, "ok", "inspect", readyMsg)
			s.migTelemetry.FinishRun(runID, "completed", "Inspection Complete", readyMsg)
			_ = s.store.Q.UpdateMigrationRunStatus(context.Background(), db.UpdateMigrationRunStatusParams{
				ID:                 runID,
				Status:             prevStatus,
				CurrentStep:        readyMsg,
				CompletedMailboxes: curRun.CompletedMailboxes,
				FailedMailboxes:    curRun.FailedMailboxes,
				SyncedMessages:     curRun.SyncedMessages,
			})
		}()

		updated, _ := s.store.Q.GetMigrationRun(ctx, runID)
		return &struct{ Body MigrationRunDTO }{Body: toMigrationRunDTO(updated)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-start",
		Method:      http.MethodPost,
		Path:        "/api/v1/migrations/{id}/start",
		Summary:     "Start migrating mailboxes, password hashes, Roundcube contacts, and signatures",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			DomainIDs []string `json:"domain_ids,omitempty"`
		}
	}) (*struct {
		Body MigrationRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		runID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		run, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, run.TenantID); err != nil {
			return nil, err
		}
		if run.Status == "discovering" || run.Status == "running" || run.Status == "delta_running" || run.Status == "queued" || run.Status == "delta_queued" {
			return nil, huma.Error409Conflict("an operation is already running")
		}
		if len(run.SshSecretEnc) == 0 || run.Status == "finalized" {
			return nil, huma.Error400BadRequest("source SSH credentials have been wiped; start a new connection")
		}
		if len(in.Body.DomainIDs) > 0 {
			s.applyTargetDomainSelection(ctx, runID, in.Body.DomainIDs)
		} else {
			if doms, dErr := s.store.Q.ListMigrationDomains(ctx, runID); dErr == nil {
				for _, d := range doms {
					if d.Selected {
						_ = s.store.Q.UpdateMigrationMailboxRoutingByDomain(ctx, db.UpdateMigrationMailboxRoutingByDomainParams{
							MigrationDomainID: d.ID,
							Selected:          true,
							OutboundMode:      d.OutboundMode,
							RelayProfileID:    d.RelayProfileID,
						})
					}
				}
				s.recomputeRunCounts(ctx, runID)
			}
		}

		if cur, gErr := s.store.Q.GetMigrationRun(ctx, runID); gErr == nil {
			run = cur
		}
		if run.SelectedDomains == 0 {
			return nil, huma.Error400BadRequest("select at least one inspected domain to migrate")
		}
		_ = s.store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
			ID:                 runID,
			Status:             "queued",
			CurrentStep:        "Queued for migration",
			CompletedMailboxes: run.CompletedMailboxes,
			FailedMailboxes:    run.FailedMailboxes,
			SyncedMessages:     run.SyncedMessages,
		})
		if s.migTelemetry == nil {
			s.migTelemetry = cpanel.NewTelemetryStore()
		}
		s.migTelemetry.StartRun(runID, "migrate", run.SelectedDomains, run.SelectedMailboxes, run.TotalSourceMessages, run.TotalSourceBytes)
		s.migTelemetry.AddEvent(runID, "info", "migration", fmt.Sprintf("Queued %d domain(s) / %d mailbox(es) (%d messages)", run.SelectedDomains, run.SelectedMailboxes, run.TotalSourceMessages))
		s.launchMigrationRun(run, false)
		s.audit(ctx, &u.ID, "migration.start", "migration_run", runID.String(), map[string]any{"source_host": run.SourceHost})
		updated, _ := s.store.Q.GetMigrationRun(ctx, runID)
		return &struct{ Body MigrationRunDTO }{Body: toMigrationRunDTO(updated)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-delta",
		Method:      http.MethodPost,
		Path:        "/api/v1/migrations/{id}/delta",
		Summary:     "Run an incremental sync to import new messages since the initial migration without duplicates",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			DomainIDs []string `json:"domain_ids,omitempty"`
		}
	}) (*struct {
		Body MigrationRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		runID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		run, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, run.TenantID); err != nil {
			return nil, err
		}
		if run.Status == "discovering" || run.Status == "running" || run.Status == "delta_running" {
			return nil, huma.Error409Conflict("an operation is already running")
		}
		if len(run.SshSecretEnc) == 0 || run.Status == "finalized" {
			return nil, huma.Error400BadRequest("source SSH credentials have been wiped")
		}
		if len(in.Body.DomainIDs) > 0 {
			s.applyTargetDomainSelection(ctx, runID, in.Body.DomainIDs)
		} else {
			if doms, dErr := s.store.Q.ListMigrationDomains(ctx, runID); dErr == nil {
				for _, d := range doms {
					if d.Selected {
						_ = s.store.Q.UpdateMigrationMailboxRoutingByDomain(ctx, db.UpdateMigrationMailboxRoutingByDomainParams{
							MigrationDomainID: d.ID,
							Selected:          true,
							OutboundMode:      d.OutboundMode,
							RelayProfileID:    d.RelayProfileID,
						})
					}
				}
				s.recomputeRunCounts(ctx, runID)
			}
		}

		if cur, gErr := s.store.Q.GetMigrationRun(ctx, runID); gErr == nil {
			run = cur
		}
		if run.SelectedDomains == 0 {
			return nil, huma.Error400BadRequest("select at least one domain for Delta Sync")
		}
		_ = s.store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
			ID:                 runID,
			Status:             "delta_queued",
			CurrentStep:        "Queued for Post-MX Final Delta Sync",
			CompletedMailboxes: run.CompletedMailboxes,
			FailedMailboxes:    run.FailedMailboxes,
			SyncedMessages:     run.SyncedMessages,
		})
		if s.migTelemetry == nil {
			s.migTelemetry = cpanel.NewTelemetryStore()
		}
		s.migTelemetry.StartRun(runID, "delta", run.SelectedDomains, run.SelectedMailboxes, run.TotalSourceMessages, run.TotalSourceBytes)
		s.migTelemetry.AddEvent(runID, "info", "delta", fmt.Sprintf("Queued Post-MX Delta Sync for %d domain(s) / %d mailbox(es)", run.SelectedDomains, run.SelectedMailboxes))
		s.launchMigrationRun(run, true)
		s.audit(ctx, &u.ID, "migration.delta_sync", "migration_run", runID.String(), map[string]any{"source_host": run.SourceHost})
		updated, _ := s.store.Q.GetMigrationRun(ctx, runID)
		return &struct{ Body MigrationRunDTO }{Body: toMigrationRunDTO(updated)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-retry-mailbox",
		Method:      http.MethodPost,
		Path:        "/api/v1/migrations/{id}/retry-mailbox/{mb_id}",
		Summary:     "Retry or incrementally sync a single mailbox",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie    string `header:"Cookie"`
		ID        string `path:"id"`
		MailboxID string `path:"mb_id"`
	}) (*struct {
		Body MigrationMailboxDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		runID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		mbID, err := uuid.Parse(in.MailboxID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid mailbox id")
		}
		run, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, run.TenantID); err != nil {
			return nil, err
		}
		if run.Status == "discovering" || run.Status == "running" || run.Status == "delta_running" || run.Status == "queued" || run.Status == "delta_queued" {
			return nil, huma.Error409Conflict("an operation is already running on this server")
		}
		if len(run.SshSecretEnc) == 0 || run.Status == "finalized" {
			return nil, huma.Error400BadRequest("source SSH credentials have been wiped")
		}
		retryCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		newSynced, err := s.migrationEngine(run.TenantID).RetryMailbox(retryCtx, runID, mbID)
		if err != nil {
			return nil, huma.Error500InternalServerError("mailbox retry failed: " + err.Error())
		}
		updated, err := s.store.Q.GetMigrationMailbox(ctx, mbID)
		if err != nil {
			return nil, huma.Error404NotFound("mailbox not found")
		}
		dto := toMigrationMailboxDTO(updated)
		n := int32(newSynced)
		dto.DeltaSynced = &n
		return &struct{ Body MigrationMailboxDTO }{Body: dto}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-verify-dns",
		Method:      http.MethodPost,
		Path:        "/api/v1/migrations/{id}/verify-dns",
		Summary:     "Verify external DNS MX, SPF, DKIM, and DMARC propagation for selected domains",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Items          []cpanel.DNSStatusReport      `json:"items"`
			ServerIdentity cloudflare.ServerMailIdentity `json:"server_identity"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		runID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		run, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, run.TenantID); err != nil {
			return nil, err
		}
		domRows, err := s.store.Q.ListMigrationDomains(ctx, runID)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		mailHost := s.effectiveHostname(ctx)
		checkCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		serverID := cloudflare.CheckServerMailIdentity(checkCtx, mailHost)
		serverIP := firstNonEmptyStr(serverID.IPv4, s.effectiveServerIP(checkCtx, mailHost))

		var results []cpanel.DNSStatusReport
		for _, d := range domRows {
			if !d.Selected && !d.Scanned {
				continue
			}
			sel, dkimPub := s.ensureMigrationDomainDKIM(checkCtx, &d, d.Scanned)
			includeBrevo := d.OutboundMode == "relay"
			if p := db.FromPgUUID(d.LocalDomainID); p != nil {
				if s.domainUsesBrevo(ctx, *p) {
					includeBrevo = true
				}
			}
			rep := cpanel.VerifyDomainDNS(checkCtx, d.DomainName, sel, dkimPub, mailHost, serverIP, includeBrevo)
			repJSON, _ := json.Marshal(rep)
			_ = s.store.Q.UpdateMigrationDomainDNS(ctx, db.UpdateMigrationDomainDNSParams{
				ID:           d.ID,
				DnsVerified:  rep.MXMatches && rep.SPFValid && rep.DKIMValid && rep.DMARCValid,
				DnsCheckJson: repJSON,
			})
			results = append(results, rep)
		}
		sort.Slice(results, func(i, j int) bool { return results[i].Domain < results[j].Domain })
		return &struct {
			Body struct {
				Items          []cpanel.DNSStatusReport      `json:"items"`
				ServerIdentity cloudflare.ServerMailIdentity `json:"server_identity"`
			}
		}{
			Body: struct {
				Items          []cpanel.DNSStatusReport      `json:"items"`
				ServerIdentity cloudflare.ServerMailIdentity `json:"server_identity"`
			}{Items: results, ServerIdentity: serverID},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-finalize",
		Method:      http.MethodDelete,
		Path:        "/api/v1/migrations/{id}/credentials",
		Summary:     "Remove encrypted source SSH credentials and temporary sync records, and lock the migration report",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body MigrationRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		runID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		runRow, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, runRow.TenantID); err != nil {
			return nil, err
		}
		s.migMu.Lock()
		if cancel, ok := s.migActive[runID]; ok && cancel != nil {
			cancel()
		}
		s.migMu.Unlock()

		if err := s.store.Q.WipeMigrationRunSecrets(ctx, runID); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		_ = s.store.Q.DeleteSyncedMessagesByRun(ctx, runID)
		if err := s.store.Q.FinalizeMigrationRun(ctx, runID); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "migration.finalize", "migration_run", runID.String(), map[string]any{"credentials_wiped": true})
		updated, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		return &struct{ Body MigrationRunDTO }{Body: toMigrationRunDTO(updated)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "migrations-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/migrations/{id}",
		Summary:     "Delete a migration run record (does not delete live migrated domains or mailboxes)",
		Tags:        []string{"Migration"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin", "tenant")
		if err != nil {
			return nil, err
		}
		runID, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid run id")
		}
		runRow, err := s.store.Q.GetMigrationRun(ctx, runID)
		if err != nil {
			return nil, huma.Error404NotFound("migration run not found")
		}
		if err := s.requireTenantAccess(u, runRow.TenantID); err != nil {
			return nil, err
		}
		s.migMu.Lock()
		if cancel, ok := s.migActive[runID]; ok && cancel != nil {
			cancel()
		}
		s.migMu.Unlock()
		if err := s.store.Q.DeleteMigrationRun(ctx, runID); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{
			Body: struct {
				Deleted bool `json:"deleted"`
			}{Deleted: true},
		}, nil
	})
}

func (s *server) recomputeRunCounts(ctx context.Context, runID uuid.UUID) {
	doms, _ := s.store.Q.ListMigrationDomains(ctx, runID)
	mbs, _ := s.store.Q.ListMigrationMailboxesByRun(ctx, runID)
	domSel := make(map[uuid.UUID]bool, len(doms))
	var selDoms, selMbs int32
	var selMsgs, selBytes int64
	for _, d := range doms {
		domSel[d.ID] = d.Selected
		if d.Selected {
			selDoms++
		}
	}
	for _, m := range mbs {
		if m.Selected && domSel[m.MigrationDomainID] {
			selMbs++
			selMsgs += int64(m.SourceMsgCount)
			selBytes += m.SourceSizeBytes
		}
	}
	_ = s.store.Q.UpdateMigrationRunCounts(ctx, db.UpdateMigrationRunCountsParams{
		ID:                  runID,
		SelectedDomains:     selDoms,
		SelectedMailboxes:   selMbs,
		TotalDomains:        int32(len(doms)),
		TotalMailboxes:      int32(len(mbs)),
		TotalSourceMessages: selMsgs,
		TotalSourceBytes:    selBytes,
	})
}

func (s *server) applyTargetDomainSelection(ctx context.Context, runID uuid.UUID, domainIDs []string) {
	targetSet := make(map[uuid.UUID]bool, len(domainIDs))
	for _, raw := range domainIDs {
		if id, err := uuid.Parse(raw); err == nil {
			targetSet[id] = true
		}
	}
	doms, _ := s.store.Q.ListMigrationDomains(ctx, runID)
	for _, d := range doms {
		want := targetSet[d.ID]
		if d.Selected != want || want {
			_ = s.store.Q.UpdateMigrationDomainPlan(ctx, db.UpdateMigrationDomainPlanParams{
				ID:             d.ID,
				Selected:       want,
				OutboundMode:   d.OutboundMode,
				RelayProfileID: d.RelayProfileID,
			})
			_ = s.store.Q.UpdateMigrationMailboxRoutingByDomain(ctx, db.UpdateMigrationMailboxRoutingByDomainParams{
				MigrationDomainID: d.ID,
				Selected:          want,
				OutboundMode:      d.OutboundMode,
				RelayProfileID:    d.RelayProfileID,
			})
		}
	}
	s.recomputeRunCounts(ctx, runID)
}

// persistScannedMigrationDomain stores a freshly inspected cPanel domain and prunes mailboxes deleted on cPanel.
func (s *server) persistScannedMigrationDomain(
	ctx context.Context,
	runID uuid.UUID,
	domRow *db.MigrationDomain,
	d cpanel.DiscoveredDomain,
	autoSelect bool,
) (mbs int32, msgs, targetMsgs, bytes, unsyncedNew int64) {
	if ctx.Err() != nil {
		return 0, 0, 0, 0, 0
	}
	aliasesJSON, _ := json.Marshal(d.Aliases)
	warnsJSON, _ := json.Marshal(d.Warnings)
	_ = s.store.Q.UpdateMigrationDomainScanned(ctx, db.UpdateMigrationDomainScannedParams{
		ID:            domRow.ID,
		MailRouting:   d.MailRouting,
		IsSuspended:   d.IsSuspended,
		CatchAllEmail: d.CatchAllEmail,
		AliasesJson:   aliasesJSON,
		MailboxCount:  int32(len(d.Mailboxes)),
		AliasCount:    int32(len(d.Aliases)),
		WarningsJson:  warnsJSON,
	})
	s.ensureMigrationDomainDKIM(ctx, domRow, true)
	selState := domRow.Selected || autoSelect
	if autoSelect && !domRow.Selected {
		_ = s.store.Q.UpdateMigrationDomainPlan(ctx, db.UpdateMigrationDomainPlanParams{
			ID:             domRow.ID,
			Selected:       true,
			OutboundMode:   domRow.OutboundMode,
			RelayProfileID: domRow.RelayProfileID,
		})
	}

	keptEmails := make([]string, 0, len(d.Mailboxes))
	for _, m := range d.Mailboxes {
		emailLower := strings.ToLower(m.Email)
		keptEmails = append(keptEmails, emailLower)
		var shEnc []byte
		if strings.TrimSpace(m.ShadowHash) != "" && s.box != nil {
			shEnc, _ = s.box.Encrypt([]byte(m.ShadowHash))
		}
		arJ, _ := json.Marshal(m.Autoresponder)
		fltJ, _ := json.Marshal(m.Filters)
		idnJ, _ := json.Marshal(m.Identities)
		cntJ, _ := json.Marshal(m.Contacts)
		fldJ, _ := json.Marshal(m.Folders)
		mWarnsJ, _ := json.Marshal(m.Warnings)

		mbRow, upErr := s.store.Q.UpsertMigrationMailboxScan(ctx, db.UpsertMigrationMailboxScanParams{
			RunID:             runID,
			MigrationDomainID: domRow.ID,
			Email:             emailLower,
			LocalPart:         m.LocalPart,
			DomainName:        m.DomainName,
			CpanelUser:        m.CPanelUser,
			SourceMaildirPath: m.MaildirPath,
			ShadowHashEnc:     shEnc,
			IsLockedInCpanel:  m.IsLocked,
			Selected:          selState,
			OutboundMode:      domRow.OutboundMode,
			RelayProfileID:    domRow.RelayProfileID,
			QuotaBytes:        m.QuotaBytes,
			AutoresponderJson: arJ,
			FiltersJson:       fltJ,
			IdentitiesJson:    idnJ,
			ContactsJson:      cntJ,
			SourceFoldersJson: fldJ,
			SourceMsgCount:    int32(m.SourceMsgs),
			SourceSizeBytes:   m.SourceBytes,
			WarningsJson:      mWarnsJ,
			Status:            "pending",
		})
		mbs++
		msgs += int64(m.SourceMsgs)
		bytes += m.SourceBytes
		if upErr == nil {
			targetMsgs += int64(mbRow.TargetMsgCount)
			if mbRow.Status == "completed" || mbRow.TargetMsgCount > 0 || len(mbRow.FolderParityJson) > 2 {
				var prevParity []cpanel.FolderParity
				_ = json.Unmarshal(mbRow.FolderParityJson, &prevParity)
				refreshedParity := cpanel.RefreshFolderParity(prevParity, m.Folders)
				parityJSON, _ := json.Marshal(refreshedParity)
				nextStep := mbRow.CurrentStep
				if mbRow.Status == "completed" {
					diff := int64(m.SourceMsgs) - int64(mbRow.TargetMsgCount)
					if diff > 0 {
						unsyncedNew += diff
						nextStep = fmt.Sprintf("+%d new message(s) on cPanel (%d/%d synced) — click Delta", diff, mbRow.TargetMsgCount, m.SourceMsgs)
					} else {
						nextStep = fmt.Sprintf("Up to date · %d/%d verified", mbRow.TargetMsgCount, m.SourceMsgs)
					}
				}
				_ = s.store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
					ID:                 mbRow.ID,
					Status:             mbRow.Status,
					CurrentStep:        nextStep,
					SyncedMsgCount:     mbRow.SyncedMsgCount,
					SkippedMsgCount:    mbRow.SkippedMsgCount,
					FailedMsgCount:     mbRow.FailedMsgCount,
					TargetMsgCount:     mbRow.TargetMsgCount,
					ContactsImported:   mbRow.ContactsImported,
					IdentitiesImported: mbRow.IdentitiesImported,
					FiltersImported:    mbRow.FiltersImported,
					FolderParityJson:   parityJSON,
					LastError:          mbRow.LastError,
				})
			}
		}
	}

	_ = s.store.Q.DeleteRemovedMigrationMailboxesByDomain(ctx, db.DeleteRemovedMigrationMailboxesByDomainParams{
		MigrationDomainID: domRow.ID,
		KeptEmails:        keptEmails,
	})
	return mbs, msgs, targetMsgs, bytes, unsyncedNew
}
