//go:build live_qa

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/auth"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/mail/hooks"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"github.com/rahulmanek/manekpanel/internal/web/nginx"
)

// TestLiveVPSZeroDirtLifecycle verifies end-to-end creation, impact scan, Trash lock, Restore,
// permanent purge, and re-addition against a live VPS + Stalwart + PostgreSQL + Nginx.
func TestLiveVPSZeroDirtLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cfg := config.Load()
	if cfg.DatabaseURL == "" || cfg.MasterKeyHex == "" {
		t.Fatal("PANEL_DATABASE_URL and PANEL_MASTER_KEY must be set (source /etc/manekpanel/manekpanel.env)")
	}
	box, err := crypto.NewBoxFromHex(cfg.MasterKeyHex)
	if err != nil {
		t.Fatalf("NewBoxFromHex: %v", err)
	}
	agent := rpc.NewClient(cfg.AgentSocketPath)
	store, err := db.Open(ctx, cfg.DatabaseURL, agent, cfg.QuarantineDir)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
	cf := cloudflare.NewClient()
	srv := newServer(cfg, store, box, agent, sw, cf)

	const domName = "cleanuptest.example.test"
	const webDom = "site.cleanuptest.example.test"
	const mbEmail = "qa@" + domName
	const aliasEmail = "info@" + domName

	// Ensure clean pre-state in case a prior aborted run left scratch rows.
	if old, err := store.Q.GetDomainByName(ctx, domName); err == nil {
		_ = srv.executeDomainPurge(ctx, old.ID, nil, DomainPurgeOptions{DeleteWebsites: true, DeleteDatabases: true, DeleteLedger: true, ForceDBOnly: true})
	}

	// Verify active panel hostname cert exists before & after.
	panelHost := srv.effectiveHostname(ctx)
	panelCertDir := filepath.Join("/etc/manekpanel/certs", panelHost)
	if _, err := os.Stat(panelCertDir); err != nil {
		t.Fatalf("expected active panel cert dir %s to exist: %v", panelCertDir, err)
	}

	// 1. Provision Domain + DKIM + Stalwart + MTA-STS Nginx vhost.
	privPEM, pubTXT, err := cloudflare.GenerateDKIMKeypair()
	if err != nil {
		t.Fatalf("GenerateDKIMKeypair: %v", err)
	}
	privEnc, _ := box.Encrypt([]byte(privPEM))
	defaultSel := srv.effectiveDKIMSelector(ctx)
	dom, err := store.Q.CreateDomain(ctx, db.CreateDomainParams{
		TenantID:       db.DefaultTenantID,
		Name:           domName,
		Status:         "active",
		MailRouting:    "local",
		DkimSelector:   defaultSel,
		DkimPrivateEnc: privEnc,
		DkimPublic:     pubTXT,
		CatchAllEmail:  "",
	})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if _, err := store.Q.UpdateDomainSettings(ctx, db.UpdateDomainSettingsParams{
		DomainID:      dom.ID,
		CatchAllEmail: "",
		MailRouting:   "local",
		MtaStsEnabled: true,
	}); err != nil {
		t.Fatalf("UpdateDomainSettings: %v", err)
	}
	if err := sw.ConfigureDomain(ctx, domName, "", false); err != nil {
		t.Fatalf("Stalwart ConfigureDomain: %v", err)
	}
	if err := sw.SyncDKIMSignature(ctx, domName, defaultSel, privPEM); err != nil {
		t.Fatalf("Stalwart SyncDKIMSignature: %v", err)
	}
	for _, sub := range []string{"mta-sts." + domName, "autoconfig." + domName} {
		if rendered, rErr := nginx.RenderMailSubdomainProxy(sub, false); rErr == nil {
			_ = agent.WriteWebsiteConfig(ctx, rpc.WebsiteConfigParams{
				Domain:  sub,
				Content: rendered,
			})
		}
	}

	// 2. Provision Mailbox, Alias, Rule, DNS Check, Quarantine + .eml, Ledger, and Linked Website + files.
	pwHash, _ := auth.HashPassword("TestPass123!")
	mb, err := store.Q.CreateMailbox(ctx, db.CreateMailboxParams{
		DomainID:             dom.ID,
		LocalPart:            "qa",
		Email:                mbEmail,
		PasswordHash:         pwHash,
		QuotaBytes:           1024 * 1024 * 100,
		OutboundMode:         "direct",
		RelayProfileID:       db.ToPgUUID(nil),
		AutoresponderEnabled: false,
		AutoresponderSubject: "",
		AutoresponderBody:    "",
		IsActive:             true,
		MaxSendsPerHour:      50,
	})
	if err != nil {
		t.Fatalf("CreateMailbox: %v", err)
	}
	if err := sw.UpsertAccount(ctx, mbEmail, "TestPass123!", 100*1024*1024); err != nil {
		t.Fatalf("Stalwart UpsertAccount: %v", err)
	}

	if _, err := store.Q.CreateAlias(ctx, db.CreateAliasParams{
		DomainID:          dom.ID,
		SourceEmail:       aliasEmail,
		DestinationEmails: []string{mbEmail},
		IsActive:          true,
	}); err != nil {
		t.Fatalf("CreateAlias: %v", err)
	}
	if err := sw.SyncForwarderAccount(ctx, aliasEmail, true); err != nil {
		t.Fatalf("Stalwart SyncForwarderAccount: %v", err)
	}

	if _, err := store.Q.CreateMailRule(ctx, db.CreateMailRuleParams{
		MailboxID:      db.ToPgUUID(&mb.ID),
		PolicyID:       db.ToPgUUID(nil),
		Direction:      "inbound",
		Name:           "QA Test Rule",
		Priority:       10,
		MatchMode:      "all",
		ConditionsJson: []byte(`[{"field":"subject","operator":"contains","value":"TEST"}]`),
		ActionsJson:    []byte(`[{"type":"allow","value":""}]`),
		IsActive:       true,
	}); err != nil {
		t.Fatalf("CreateMailRule: %v", err)
	}

	if _, err := store.Q.UpsertDNSCheck(ctx, db.UpsertDNSCheckParams{
		DomainID:   dom.ID,
		RecordType: "TXT",
		RecordName: domName,
		Expected:   "v=spf1 ~all",
		Actual:     "",
		IsValid:    false,
	}); err != nil {
		t.Fatalf("UpsertDNSCheck: %v", err)
	}

	rawEML := []byte("From: spam@bad.test\r\nTo: " + mbEmail + "\r\nSubject: QA Quarantine\r\n\r\nhi\r\n")
	emlName := "qa-" + uuid.NewString() + ".eml"
	ledgerID, err := store.RecordHookOutcome(ctx, hooks.LedgerOutcome{
		MessageID:   "<qa-" + uuid.NewString() + "@" + domName + ">",
		MailboxID:   &mb.ID,
		Direction:   rules.DirectionInbound,
		FromAddr:    "sender@example.com",
		ToAddrs:     []string{mbEmail},
		Subject:     "QA Ledger",
		FinalStatus: "accepted",
		Stage:       "data",
		Reason:      "clean test",
	})
	if err != nil {
		t.Fatalf("RecordHookOutcome: %v", err)
	}
	if err := store.SaveQuarantine(ctx, hooks.QuarantineInput{
		LedgerID:   ledgerID,
		MailboxID:  &mb.ID,
		Direction:  rules.DirectionInbound,
		FromAddr:   "spam@bad.test",
		ToAddrs:    []string{mbEmail},
		Subject:    "QA Quarantine",
		RawEML:     rawEML,
		RawEMLName: emlName,
	}); err != nil {
		t.Fatalf("SaveQuarantine: %v", err)
	}

	docRoot := "/var/www/" + webDom + "/public"
	renderedSite, err := nginx.RenderSite(nginx.SiteSpec{
		Domain:      webDom,
		DocRoot:     docRoot,
		RuntimeType: "static",
	})
	if err != nil {
		t.Fatalf("RenderSite: %v", err)
	}
	if err := agent.WriteWebsiteConfig(ctx, rpc.WebsiteConfigParams{
		Domain:  webDom,
		DocRoot: docRoot,
		Content: renderedSite,
	}); err != nil {
		t.Fatalf("WriteWebsiteConfig: %v", err)
	}
	if err := agent.FsWrite(ctx, filepath.Join(docRoot, "index.html"), []byte("<h1>qa</h1>")); err != nil {
		t.Fatalf("FsWrite docRoot: %v", err)
	}
	if _, err := store.Q.CreateWebsite(ctx, db.CreateWebsiteParams{
		TenantID:     db.DefaultTenantID,
		DomainID:     db.ToPgUUID(&dom.ID),
		Domain:       webDom,
		Aliases:      []string{},
		DocRoot:      docRoot,
		RuntimeType:  "static",
		PhpVersion:   "8.5",
		UpstreamPort: 3000,
		Status:       "active",
	}); err != nil {
		t.Fatalf("CreateWebsite: %v", err)
	}

	const testSftpUser = "qa_cleanuptest_sftp"
	sftpHash, _ := auth.HashPassword("SftpPass123!")
	if _, err := store.Q.CreateSFTPAccount(ctx, db.CreateSFTPAccountParams{
		TenantID:     db.DefaultTenantID,
		DomainID:     db.ToPgUUID(&dom.ID),
		Username:     testSftpUser,
		HomeDir:      docRoot,
		PasswordHash: sftpHash,
		ReadOnly:     false,
		IsActive:     true,
	}); err != nil {
		t.Fatalf("CreateSFTPAccount: %v", err)
	}

	const testDBName = "qa_cleanuptest_db"
	const testDBUser = "qa_cleanuptest_u"
	_ = agent.DropDB(ctx, rpc.DBProvisionParams{Engine: "postgresql", DBName: testDBName, DBUser: testDBUser})
	if err := agent.ProvisionDB(ctx, rpc.DBProvisionParams{
		Engine: "postgresql",
		DBName: testDBName,
		DBUser: testDBUser,
		DBPass: "DbPass12345!",
	}); err != nil {
		t.Fatalf("ProvisionDB: %v", err)
	}
	dbRow, err := store.Q.CreateManagedDatabase(ctx, db.CreateManagedDatabaseParams{
		TenantID:   db.DefaultTenantID,
		Engine:     "postgresql",
		DomainID:   db.ToPgUUID(&dom.ID),
		DbName:     testDBName,
		DbUsername: testDBUser,
	})
	if err != nil {
		t.Fatalf("CreateManagedDatabase: %v", err)
	}

	// 3. Verify Impact Scan detects EVERY linked item (Mail + Websites + SFTP + Databases).
	impact, err := srv.scanDomainImpact(ctx, dom.ID)
	if err != nil {
		t.Fatalf("scanDomainImpact: %v", err)
	}
	if impact.MailboxesCount != 1 || impact.AliasesCount != 1 || impact.RulesCount != 1 ||
		impact.DNSChecksCount != 1 || impact.QuarantineCount != 1 || impact.LedgerCount < 1 ||
		len(impact.MTASubdomains) != 2 || len(impact.Websites) != 1 ||
		len(impact.SFTPAccounts) != 1 || len(impact.Databases) != 1 {
		t.Fatalf("incomplete impact scan: %+v", impact)
	}

	// 4. Move to Trash -> verify runtime mailbox lock immediately rejects logins/mail.
	if _, err := srv.trashDomain(ctx, uuid.Nil, dom.ID); err != nil {
		t.Fatalf("trashDomain: %v", err)
	}
	rt, err := store.LookupMailboxRuntime(ctx, mbEmail, nil, rules.DirectionOutbound)
	if err != nil {
		t.Fatalf("LookupMailboxRuntime while trashed: %v", err)
	}
	if rt.IsActive {
		t.Fatal("expected trashed domain mailbox to be locked (IsActive=false)")
	}
	if mbCheck, err := store.Q.GetMailboxByEmail(ctx, mbEmail); err != nil || !mbCheck.DomainDeletedAt.Valid {
		t.Fatalf("expected GetMailboxByEmail DomainDeletedAt valid while trashed, got err=%v row=%+v", err, mbCheck)
	}

	// 5. Restore from Trash -> verify runtime unlocks immediately.
	if _, err := srv.restoreDomain(ctx, uuid.Nil, dom.ID); err != nil {
		t.Fatalf("restoreDomain: %v", err)
	}
	rt2, err := store.LookupMailboxRuntime(ctx, mbEmail, nil, rules.DirectionOutbound)
	if err != nil || !rt2.IsActive {
		t.Fatalf("expected restored domain mailbox IsActive=true, got active=%v err=%v", rt2.IsActive, err)
	}

	// 6. Execute Permanent Purge with DeleteWebsites=true, DeleteDatabases=false:
	// Must remove Mail + Websites + /var/www files + SFTP, while KEEPING the linked Database!
	if err := srv.executeDomainPurge(ctx, dom.ID, nil, DomainPurgeOptions{
		DeleteWebsites:  true,
		DeleteDatabases: false,
		DeleteLedger:    true,
	}); err != nil {
		t.Fatalf("executeDomainPurge (web+sftp): %v", err)
	}

	// 7. Assert no leftover Mail, Website, or SFTP artifacts remain, and the database is preserved.
	if _, err := store.Q.GetDomainByName(ctx, domName); err == nil {
		t.Fatal("expected domain row deleted in PostgreSQL")
	}
	if _, err := store.Q.GetSFTPAccountByUsername(ctx, testSftpUser); err == nil {
		t.Fatalf("expected SFTP account %s deleted when DeleteWebsites=true", testSftpUser)
	}
	if survivedDB, err := store.Q.GetManagedDatabase(ctx, dbRow.ID); err != nil || survivedDB.DomainID.Valid {
		t.Fatalf("expected DB row preserved with domain_id=NULL when DeleteDatabases=false, got err=%v row=%+v", err, survivedDB)
	}
	if qRows, _ := store.Q.ListQuarantineByDomainMatch(ctx, db.ListQuarantineByDomainMatchParams{Lower: domName}); len(qRows) != 0 {
		t.Fatalf("expected 0 quarantine rows, got %d", len(qRows))
	}
	if lCnt, _ := store.Q.CountLedgerByDomainMatch(ctx, db.CountLedgerByDomainMatchParams{Lower: domName}); lCnt != 0 {
		t.Fatalf("expected 0 ledger rows, got %d", lCnt)
	}
	if sites, _ := store.Q.ListWebsitesByDomainMatch(ctx, db.ListWebsitesByDomainMatchParams{Lower: domName}); len(sites) != 0 {
		t.Fatalf("expected 0 websites rows, got %d", len(sites))
	}
	for _, leftoverPath := range []string{
		filepath.Join(cfg.QuarantineDir, emlName),
		filepath.Join("/etc/nginx/sites-enabled", webDom+".conf"),
		filepath.Join("/etc/nginx/sites-enabled", "mta-sts."+domName+".conf"),
		filepath.Join("/etc/nginx/sites-enabled", "autoconfig."+domName+".conf"),
		"/var/www/" + webDom,
	} {
		if _, err := os.Stat(leftoverPath); !os.IsNotExist(err) {
			t.Fatalf("LEFTOVER FOUND at %s (err=%v)", leftoverPath, err)
		}
	}
	if usageMap, err := sw.GetAccountsDiskUsage(ctx); err != nil {
		t.Fatalf("Stalwart GetAccountsDiskUsage: %v", err)
	} else {
		for acct := range usageMap {
			if strings.HasSuffix(strings.ToLower(acct), "@"+domName) {
				t.Fatalf("LEFTOVER FOUND in Stalwart account: %s", acct)
			}
		}
	}
	// Verify production SSL cert for panelHost is untouched!
	if _, err := os.Stat(panelCertDir); err != nil {
		t.Fatalf("CRITICAL: active panel cert dir %s missing after cleanup: %v", panelCertDir, err)
	}

	// 8. Re-add the domain, re-attach the DB, then purge with DeleteDatabases=true and verify no leftovers remain.
	priv2, pub2, _ := cloudflare.GenerateDKIMKeypair()
	if strings.TrimSpace(pub2) == strings.TrimSpace(pubTXT) {
		t.Fatal("expected freshly generated DKIM key")
	}
	priv2Enc, _ := box.Encrypt([]byte(priv2))
	dom2, err := store.Q.CreateDomain(ctx, db.CreateDomainParams{
		TenantID:       db.DefaultTenantID,
		Name:           domName,
		DkimSelector:   defaultSel,
		DkimPrivateEnc: priv2Enc,
		DkimPublic:     pub2,
		MailRouting:    "local",
		Status:         "active",
	})
	if err != nil {
		t.Fatalf("Re-CreateDomain failed: %v", err)
	}
	if err := sw.ConfigureDomain(ctx, domName, "", false); err != nil {
		t.Fatalf("Re-ConfigureDomain in Stalwart: %v", err)
	}
	_ = store.Q.DeleteManagedDatabase(ctx, dbRow.ID)
	dbRow2, err := store.Q.CreateManagedDatabase(ctx, db.CreateManagedDatabaseParams{
		TenantID:   db.DefaultTenantID,
		Engine:     "postgresql",
		DomainID:   db.ToPgUUID(&dom2.ID),
		DbName:     testDBName,
		DbUsername: testDBUser,
	})
	if err != nil {
		t.Fatalf("Re-CreateManagedDatabase: %v", err)
	}
	if err := srv.executeDomainPurge(ctx, dom2.ID, nil, DomainPurgeOptions{DeleteWebsites: true, DeleteDatabases: true, DeleteLedger: true}); err != nil {
		t.Fatalf("final cleanup purge failed: %v", err)
	}
	if _, err := store.Q.GetManagedDatabase(ctx, dbRow2.ID); err == nil {
		t.Fatalf("expected managed database %s deleted when DeleteDatabases=true", testDBName)
	}
}
