package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/db"
)

type ImpactWebsiteItem struct {
	ID            string `json:"id"`
	Domain        string `json:"domain"`
	DocRoot       string `json:"doc_root"`
	SSLEnabled    bool   `json:"ssl_enabled"`
	SharedDocRoot bool   `json:"shared_doc_root"`
}

type ImpactDatabaseItem struct {
	ID         string `json:"id"`
	Engine     string `json:"engine"`
	DBName     string `json:"db_name"`
	DBUsername string `json:"db_username"`
}

type ImpactSFTPItem struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	HomeDir  string `json:"home_dir"`
}

// DomainImpactDTO reports every database, mail, file, cert, and hosting item linked to a domain.
type DomainImpactDTO struct {
	DomainID               string               `json:"domain_id"`
	DomainName             string               `json:"domain_name"`
	Status                 string               `json:"status"`
	DeleteError            string               `json:"delete_error"`
	MailboxesCount         int                  `json:"mailboxes_count"`
	MailboxEmails          []string             `json:"mailbox_emails"`
	MailboxBytes           int64                `json:"mailbox_bytes"`
	AliasesCount           int                  `json:"aliases_count"`
	AliasEmails            []string             `json:"alias_emails"`
	RulesCount             int                  `json:"rules_count"`
	PolicyLinksCount       int                  `json:"policy_links_count"`
	CountersCount          int                  `json:"counters_count"`
	AutoresponderLogsCount int                  `json:"autoresponder_logs_count"`
	DNSChecksCount         int                  `json:"dns_checks_count"`
	DKIMSelector           string               `json:"dkim_selector"`
	QuarantineCount        int                  `json:"quarantine_count"`
	QuarantineFiles        []string             `json:"quarantine_files"`
	QueuedMessagesCount    int                  `json:"queued_messages_count"`
	MTASubdomains          []string             `json:"mta_subdomains"`
	LedgerCount            int                  `json:"ledger_count"`
	Websites               []ImpactWebsiteItem  `json:"websites"`
	Databases              []ImpactDatabaseItem `json:"databases"`
	SFTPAccounts           []ImpactSFTPItem     `json:"sftp_accounts"`
}

type DomainPurgeOptions struct {
	DeleteWebsites  bool `json:"delete_websites"`
	DeleteDatabases bool `json:"delete_databases"`
	DeleteLedger    bool `json:"delete_ledger"`
	ForceDBOnly     bool `json:"force_db_only"`
}

func (s *server) scanDomainImpact(ctx context.Context, id uuid.UUID) (*DomainImpactDTO, error) {
	dom, err := s.store.Q.GetDomain(ctx, id)
	if err != nil {
		return nil, err
	}
	domLower := strings.ToLower(dom.Name)

	mbs, _ := s.store.Q.ListMailboxesByDomain(ctx, dom.ID)
	usageByEmail := map[string]int64{}
	if s.stalwart != nil {
		if uMap, uErr := s.stalwart.GetAccountsDiskUsage(ctx); uErr == nil {
			usageByEmail = uMap
		}
	}
	mbEmails := make([]string, 0, len(mbs))
	var totalBytes int64
	for _, m := range mbs {
		mbEmails = append(mbEmails, m.Email)
		totalBytes += usageByEmail[strings.ToLower(m.Email)]
	}

	aliases, _ := s.store.Q.ListAliasesByDomain(ctx, dom.ID)
	aliasEmails := make([]string, 0, len(aliases))
	for _, a := range aliases {
		aliasEmails = append(aliasEmails, a.SourceEmail)
	}

	rulesCnt, _ := s.store.Q.CountMailRulesByDomain(ctx, dom.ID)
	polLinksCnt, _ := s.store.Q.CountMailboxPolicyLinksByDomain(ctx, dom.ID)
	countersCnt, _ := s.store.Q.CountSendCountersByDomain(ctx, dom.ID)
	arCnt, _ := s.store.Q.CountAutoresponderLogsByDomain(ctx, dom.ID)
	dnsCnt, _ := s.store.Q.CountDNSChecksByDomain(ctx, dom.ID)

	qRows, _ := s.store.Q.ListQuarantineByDomainMatch(ctx, db.ListQuarantineByDomainMatchParams{
		DomainID: db.ToPgUUID(&dom.ID),
		Lower:    domLower,
	})
	qFiles := make([]string, 0, len(qRows))
	for _, q := range qRows {
		if q.RawEmlPath != "" {
			qFiles = append(qFiles, filepath.Base(q.RawEmlPath))
		}
	}

	queuedCnt := 0
	if s.stalwart != nil {
		if qItems, qErr := s.stalwart.ListQueue(ctx); qErr == nil {
			for _, qi := range qItems {
				matched := strings.HasSuffix(strings.ToLower(qi.ReturnPath), "@"+domLower)
				if !matched {
					for rcpt := range qi.Recipients {
						if strings.HasSuffix(strings.ToLower(rcpt), "@"+domLower) {
							matched = true
							break
						}
					}
				}
				if matched {
					queuedCnt++
				}
			}
		}
	}

	var mtaSubs []string
	if dom.MtaStsEnabled {
		mtaSubs = []string{"mta-sts." + dom.Name, "autoconfig." + dom.Name}
	}

	ledgerCnt, _ := s.store.Q.CountLedgerByDomainMatch(ctx, db.CountLedgerByDomainMatchParams{
		DomainID: db.ToPgUUID(&dom.ID),
		Lower:    domLower,
	})

	siteRows, _ := s.store.Q.ListWebsitesByDomainMatch(ctx, db.ListWebsitesByDomainMatchParams{
		DomainID: db.ToPgUUID(&dom.ID),
		Lower:    domLower,
	})
	sites := make([]ImpactWebsiteItem, 0, len(siteRows))
	for _, w := range siteRows {
		shared, _ := s.store.Q.CountWebsitesSharingDocRoot(ctx, db.CountWebsitesSharingDocRootParams{
			DocRoot: w.DocRoot,
			ID:      w.ID,
		})
		sites = append(sites, ImpactWebsiteItem{
			ID:            w.ID.String(),
			Domain:        w.Domain,
			DocRoot:       w.DocRoot,
			SSLEnabled:    w.SslEnabled,
			SharedDocRoot: shared > 0,
		})
	}

	dbRows, _ := s.store.Q.ListManagedDatabasesByDomain(ctx, db.ToPgUUID(&dom.ID))
	dbs := make([]ImpactDatabaseItem, 0, len(dbRows))
	for _, d := range dbRows {
		dbs = append(dbs, ImpactDatabaseItem{
			ID:         d.ID.String(),
			Engine:     d.Engine,
			DBName:     d.DbName,
			DBUsername: d.DbUsername,
		})
	}

	sftpRows, _ := s.store.Q.ListSFTPAccountsByDomain(ctx, db.ListSFTPAccountsByDomainParams{
		DomainID: db.ToPgUUID(&dom.ID),
		Lower:    domLower,
	})
	sftps := make([]ImpactSFTPItem, 0, len(sftpRows))
	for _, sa := range sftpRows {
		sftps = append(sftps, ImpactSFTPItem{
			ID:       sa.ID.String(),
			Username: sa.Username,
			HomeDir:  sa.HomeDir,
		})
	}

	return &DomainImpactDTO{
		DomainID:               dom.ID.String(),
		DomainName:             dom.Name,
		Status:                 dom.Status,
		DeleteError:            dom.DeleteError,
		MailboxesCount:         len(mbs),
		MailboxEmails:          mbEmails,
		MailboxBytes:           totalBytes,
		AliasesCount:           len(aliases),
		AliasEmails:            aliasEmails,
		RulesCount:             int(rulesCnt),
		PolicyLinksCount:       int(polLinksCnt),
		CountersCount:          int(countersCnt),
		AutoresponderLogsCount: int(arCnt),
		DNSChecksCount:         int(dnsCnt),
		DKIMSelector:           dom.DkimSelector,
		QuarantineCount:        len(qRows),
		QuarantineFiles:        qFiles,
		QueuedMessagesCount:    queuedCnt,
		MTASubdomains:          mtaSubs,
		LedgerCount:            int(ledgerCnt),
		Websites:               sites,
		Databases:              dbs,
		SFTPAccounts:           sftps,
	}, nil
}

func (s *server) trashDomain(ctx context.Context, userID uuid.UUID, domainID uuid.UUID) (db.GetDomainRow, error) {
	dom, err := s.store.Q.GetDomain(ctx, domainID)
	if err != nil {
		return db.GetDomainRow{}, err
	}
	if dom.Status == "deleting" {
		return db.GetDomainRow{}, fmt.Errorf("domain is currently being purged")
	}
	mbs, _ := s.store.Q.ListMailboxesByDomain(ctx, domainID)
	aliases, _ := s.store.Q.ListAliasesByDomain(ctx, domainID)

	_ = s.store.Q.SetDomainMailboxesActive(ctx, db.SetDomainMailboxesActiveParams{
		DomainID: domainID,
		IsActive: false,
	})
	if s.stalwart != nil {
		for _, m := range mbs {
			_ = s.stalwart.UpdateAccount(ctx, m.Email, "", m.QuotaBytes, false)
		}
		for _, a := range aliases {
			_ = s.stalwart.SyncForwarderAccount(ctx, a.SourceEmail, false)
		}
	}
	if _, err := s.store.Q.SoftDeleteDomain(ctx, domainID); err != nil {
		return db.GetDomainRow{}, err
	}
	trashed, err := s.store.Q.GetDomain(ctx, domainID)
	if err != nil {
		return db.GetDomainRow{}, err
	}
	s.syncStalwartOutboundRouting(ctx)
	s.audit(ctx, &userID, "mail.domain_trash", "domain", domainID.String(), map[string]any{"name": dom.Name})
	return trashed, nil
}

func (s *server) restoreDomain(ctx context.Context, userID uuid.UUID, domainID uuid.UUID) (db.GetDomainRow, error) {
	dom, err := s.store.Q.GetDomain(ctx, domainID)
	if err != nil {
		return db.GetDomainRow{}, err
	}
	if dom.Status == "deleting" {
		return db.GetDomainRow{}, fmt.Errorf("domain purge already in progress")
	}
	if _, err := s.store.Q.RestoreDomain(ctx, domainID); err != nil {
		return db.GetDomainRow{}, err
	}
	restored, err := s.store.Q.GetDomain(ctx, domainID)
	if err != nil {
		return db.GetDomainRow{}, err
	}
	_ = s.store.Q.SetDomainMailboxesActive(ctx, db.SetDomainMailboxesActiveParams{
		DomainID: domainID,
		IsActive: true,
	})
	if s.stalwart != nil {
		_ = s.stalwart.ConfigureDomain(ctx, restored.Name, restored.CatchAllEmail, restored.MailRouting == "remote")
		mbs, _ := s.store.Q.ListMailboxesByDomain(ctx, domainID)
		for _, m := range mbs {
			_ = s.stalwart.UpdateAccount(ctx, m.Email, "", m.QuotaBytes, true)
		}
		aliases, _ := s.store.Q.ListAliasesByDomain(ctx, domainID)
		for _, a := range aliases {
			_ = s.stalwart.SyncForwarderAccount(ctx, a.SourceEmail, a.IsActive)
		}
		s.syncStalwartOutboundRouting(ctx)
	}
	s.audit(ctx, &userID, "mail.domain_restore", "domain", domainID.String(), map[string]any{"name": restored.Name})
	return restored, nil
}

func (s *server) enqueueDomainPurge(ctx context.Context, userID uuid.UUID, domainID uuid.UUID, opts DomainPurgeOptions) (*db.BackgroundJob, error) {
	dom, err := s.store.Q.GetDomain(ctx, domainID)
	if err != nil {
		return nil, err
	}
	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	q := s.store.Q.WithTx(tx)

	if _, err := q.SetDomainDeleting(ctx, domainID); err != nil {
		return nil, err
	}
	_ = q.SetDomainMailboxesActive(ctx, db.SetDomainMailboxesActiveParams{
		DomainID: domainID,
		IsActive: false,
	})
	payload, _ := json.Marshal(opts)
	job, err := q.CreateBackgroundJob(ctx, db.CreateBackgroundJobParams{
		JobType:     "domain.purge",
		TargetID:    domainID.String(),
		TargetLabel: dom.Name,
		PayloadJson: payload,
		CurrentStep: "Queued for permanent cleanup",
	})
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	s.audit(ctx, &userID, "mail.domain_purge_queued", "domain", domainID.String(), opts)
	s.kickWorker()
	return &job, nil
}

func (s *server) executeDomainPurge(ctx context.Context, domainID uuid.UUID, jobID *uuid.UUID, opts DomainPurgeOptions) error {
	progress := func(step string, pct int32) {
		if jobID != nil {
			_ = s.store.Q.UpdateBackgroundJobProgress(ctx, db.UpdateBackgroundJobProgressParams{
				ID:          *jobID,
				CurrentStep: step,
				ProgressPct: pct,
			})
			s.broadcastEvent("job.progress", map[string]any{
				"job_id": jobID.String(), "step": step, "pct": pct,
			})
		}
	}

	dom, err := s.store.Q.GetDomain(ctx, domainID)
	if err != nil {
		// Domain already deleted.
		return nil
	}
	domLower := strings.ToLower(dom.Name)
	panelHost := s.effectiveHostname(ctx)
	isPanelHost := panelHost != "" && strings.EqualFold(domLower, strings.TrimSpace(panelHost))

	progress("Purging Stalwart accounts, DKIM, queue, and domain", 20)
	if s.stalwart != nil && !opts.ForceDBOnly && !isPanelHost {
		if err := s.stalwart.PurgeDomainResources(ctx, dom.Name); err != nil {
			_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
			return fmt.Errorf("stalwart teardown failed: %w", err)
		}
	}
	if s.stalwart != nil {
		s.syncStalwartOutboundRouting(ctx)
	}

	progress("Removing quarantine emails & disk blobs", 40)
	qRows, _ := s.store.Q.ListQuarantineByDomainMatch(ctx, db.ListQuarantineByDomainMatchParams{
		DomainID: db.ToPgUUID(&dom.ID),
		Lower:    domLower,
	})
	for _, qr := range qRows {
		if err := s.deleteQuarantineBlobSafe(ctx, qr.RawEmlPath); err != nil && !opts.ForceDBOnly {
			_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
			return fmt.Errorf("delete quarantine blob %s: %w", qr.RawEmlPath, err)
		}
	}
	if err := s.store.Q.DeleteQuarantineByDomainMatch(ctx, db.DeleteQuarantineByDomainMatchParams{
		DomainID: db.ToPgUUID(&dom.ID),
		Lower:    domLower,
	}); err != nil && !opts.ForceDBOnly {
		_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
		return fmt.Errorf("delete quarantine rows: %w", err)
	}

	progress("Removing MTA-STS / Autoconfig Nginx configs & SSL certs", 55)
	if s.agent != nil {
		for _, sub := range []string{"mta-sts." + dom.Name, "autoconfig." + dom.Name} {
			if err := s.agent.CleanupWebsite(ctx, rpc.DomainCleanupParams{
				Domain:      sub,
				DeleteCerts: true,
				ProtectHost: panelHost,
			}); err != nil && !opts.ForceDBOnly {
				_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
				return fmt.Errorf("cleanup mail subdomain %s: %w", sub, err)
			}
			_ = s.store.Q.DeleteSSLCertificateByDomain(ctx, sub)
		}
	}

	if opts.DeleteWebsites {
		progress("Removing linked websites, certs, web files & SFTP accounts", 70)
		sites, _ := s.store.Q.ListWebsitesByDomainMatch(ctx, db.ListWebsitesByDomainMatchParams{
			DomainID: db.ToPgUUID(&dom.ID),
			Lower:    domLower,
		})
		for _, site := range sites {
			shared, _ := s.store.Q.CountWebsitesSharingDocRoot(ctx, db.CountWebsitesSharingDocRootParams{
				DocRoot: site.DocRoot,
				ID:      site.ID,
			})
			if s.agent != nil {
				if err := s.agent.CleanupWebsite(ctx, rpc.DomainCleanupParams{
					Domain:        site.Domain,
					DeleteCerts:   true,
					DeleteDocRoot: shared == 0,
					DocRoot:       site.DocRoot,
					ProtectHost:   panelHost,
				}); err != nil && !opts.ForceDBOnly {
					_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
					return fmt.Errorf("cleanup website %s: %w", site.Domain, err)
				}
			}
			_ = s.store.Q.DeleteSSLCertificateByDomain(ctx, site.Domain)
			if err := s.store.Q.DeleteWebsite(ctx, site.ID); err != nil && !opts.ForceDBOnly {
				_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
				return fmt.Errorf("delete website %s row: %w", site.Domain, err)
			}
		}
		sftps, _ := s.store.Q.ListSFTPAccountsByDomain(ctx, db.ListSFTPAccountsByDomainParams{
			DomainID: db.ToPgUUID(&dom.ID),
			Lower:    domLower,
		})
		for _, sa := range sftps {
			if err := s.store.Q.DeleteSFTPAccount(ctx, sa.ID); err != nil && !opts.ForceDBOnly {
				_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
				return fmt.Errorf("delete sftp %s: %w", sa.Username, err)
			}
		}
	}

	if opts.DeleteDatabases {
		progress("Dropping linked databases and DB users", 82)
		dbs, _ := s.store.Q.ListManagedDatabasesByDomain(ctx, db.ToPgUUID(&dom.ID))
		for _, dbRow := range dbs {
			if s.agent != nil {
				if err := s.agent.DropDB(ctx, rpc.DBProvisionParams{
					Engine: dbRow.Engine,
					DBName: dbRow.DbName,
					DBUser: dbRow.DbUsername,
				}); err != nil && !opts.ForceDBOnly {
					_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
					return fmt.Errorf("drop db %s: %w", dbRow.DbName, err)
				}
			}
			if err := s.store.Q.DeleteManagedDatabase(ctx, dbRow.ID); err != nil && !opts.ForceDBOnly {
				_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
				return fmt.Errorf("delete database %s row: %w", dbRow.DbName, err)
			}
		}
	}

	if opts.DeleteLedger {
		progress("Deleting delivery logs and events", 92)
		if err := s.store.Q.DeleteLedgerByDomainMatch(ctx, db.DeleteLedgerByDomainMatchParams{
			DomainID: db.ToPgUUID(&dom.ID),
			Lower:    domLower,
		}); err != nil && !opts.ForceDBOnly {
			_ = s.store.Q.SetDomainDeleteError(ctx, db.SetDomainDeleteErrorParams{ID: dom.ID, DeleteError: err.Error()})
			return fmt.Errorf("delete ledger rows: %w", err)
		}
	}

	progress("Finalizing PostgreSQL cleanup", 97)
	if err := s.store.Q.DeleteDomain(ctx, dom.ID); err != nil {
		return fmt.Errorf("delete domain row: %w", err)
	}
	return nil
}

func (s *server) deleteQuarantineBlobSafe(ctx context.Context, rawPath string) error {
	name := filepath.Base(strings.TrimSpace(rawPath))
	if name == "" || name == "." {
		return nil
	}
	if s.agent != nil {
		return s.agent.DeleteQuarantineBlob(ctx, name)
	}
	if s.cfg.QuarantineDir != "" {
		if err := os.Remove(filepath.Join(s.cfg.QuarantineDir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (s *server) waitJobBriefly(ctx context.Context, jobID uuid.UUID, maxWait time.Duration) db.BackgroundJob {
	deadline := time.Now().Add(maxWait)
	for {
		j, err := s.store.Q.GetBackgroundJob(ctx, jobID)
		if err == nil && (j.Status == "completed" || j.Status == "failed") {
			return j
		}
		if time.Now().After(deadline) {
			return j
		}
		time.Sleep(120 * time.Millisecond)
	}
}
