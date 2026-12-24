package cpanel

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/google/uuid"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	_ "modernc.org/sqlite"
)

func TestParseDomainAndMailConfigs(t *testing.T) {
	trueDoms := ParseTrueUserDomains("# comment\nacme.test: acmeuser\nexample.org: exuser\n")
	if trueDoms["acme.test"] != "acmeuser" || trueDoms["example.org"] != "exuser" {
		t.Fatalf("ParseTrueUserDomains mismatch: %+v", trueDoms)
	}

	udd := ParseUserDataDomains("shop.acme.test: acmeuser==root==addon==acme.test==/home/acmeuser/public_html\n")
	if udd["shop.acme.test"].DomainType != "addon" || udd["shop.acme.test"].CPanelUser != "acmeuser" {
		t.Fatalf("ParseUserDataDomains mismatch: %+v", udd)
	}

	sh := ParseShadowFile("alice:$6$salt123$hashval:19500:0:99999:7:::\nlocked:!$6$x:19500::::::\nempty:*:::::::\n")
	if sh["alice"].Locked || !strings.HasPrefix(sh["alice"].Hash, "$6$") {
		t.Fatalf("alice shadow entry wrong: %+v", sh["alice"])
	}
	if !sh["locked"].Locked || !sh["empty"].Locked {
		t.Fatalf("locked shadow entries should be marked locked: %+v", sh)
	}

	qm := ParseQuotaFile("alice:524288000\nunlim:unlimited\n")
	if qm["alice"] != 524288000 {
		t.Fatalf("quota mismatch: %+v", qm)
	}
	if ParseMaildirSizeQuota("1073741824S,0C\n123 1\n") != 1073741824 {
		t.Fatalf("maildirsize quota parse failed")
	}

	valiasData := `
alice@acme.test: boss@external.org, alice@acme.test
info: alice@acme.test, sales@acme.test
ooo@acme.test: "|/usr/local/cpanel/bin/autorespond ooo@acme.test /home/acmeuser/.autorespond"
badpipe: "|/home/acmeuser/ticket.php"
*: catchall@acme.test
`
	catchAll, aliases, autoresponders, warns := ParseValiasesFile("acme.test", valiasData)
	if catchAll != "catchall@acme.test" {
		t.Fatalf("expected catchAll=catchall@acme.test, got %q", catchAll)
	}
	if !autoresponders["ooo@acme.test"] {
		t.Fatalf("expected autoresponder active for ooo@acme.test")
	}
	if len(warns) == 0 {
		t.Fatalf("expected warning for custom pipe forwarder")
	}
	if len(aliases) < 2 {
		t.Fatalf("expected aliases parsed, got %+v", aliases)
	}
}

func TestParseAutoresponderAndFilterYAML(t *testing.T) {
	now := time.Unix(1700000000, 0)
	arRaw := "From: alice@acme.test\nSubject: On Vacation\nStart: 1699900000\nStop: 1700100000\n\nI am away until Monday.\n"
	ar := ParseAutoresponderFile(arRaw, true, now)
	if !ar.Enabled || ar.Subject != "On Vacation" || !strings.Contains(ar.Body, "until Monday") {
		t.Fatalf("unexpected autoresponder parse: %+v", ar)
	}

	// Expired stop timestamp disables active flag automatically
	arExpired := ParseAutoresponderFile(arRaw, true, time.Unix(1700500000, 0))
	if arExpired.Enabled {
		t.Fatalf("expected expired autoresponder to evaluate Enabled=false")
	}

	yml := `
filter:
  - filtername: Block Invoices Spam
    rules:
      - match: contains
        opt: or
        part: "$header_subject:"
        val: "Fake Invoice"
      - match: is
        opt: and
        part: "$header_from:"
        val: "scam@bad.test"
    actions:
      - action: fail
        dest: "Blocked spam"
  - filtername: Save Into Subfolder
    rules:
      - match: contains
        part: "$header_from:"
        val: "vendor.test"
    actions:
      - action: save
        dest: "$home/mail/acme.test/alice/.Archive"
`
	flts, err := ParseFilterYAML(yml)
	if err != nil {
		t.Fatal(err)
	}
	if len(flts) != 2 || !flts[0].Supported || flts[0].Actions[0].Type != "block_logged" {
		t.Fatalf("expected filter 0 supported block_logged, got %+v", flts)
	}
	if flts[1].Supported || flts[1].Warning == "" {
		t.Fatalf("expected unsupported save folder filter to be flagged, got %+v", flts[1])
	}
}

func TestMaildirDecodeAndFolderMapping(t *testing.T) {
	base, flags, ok := ParseMaildirFilename("1704110400.M123P99.host,S=456:2,SF")
	if !ok || base != "1704110400.M123P99.host,S=456" || len(flags) != 2 || flags[0] != imap.FlagSeen || flags[1] != imap.FlagFlagged {
		t.Fatalf("ParseMaildirFilename mismatch: base=%q flags=%+v ok=%v", base, flags, ok)
	}
	if _, _, ok := ParseMaildirFilename("dovecot.index.cache"); ok {
		t.Fatalf("dovecot index file must be ignored")
	}

	if n, role := MapMaildirFolder(".Sent"); n != "Sent Items" || role != "sent" {
		t.Fatalf("expected .Sent -> Sent Items/sent, got %s/%s", n, role)
	}
	if n, role := MapMaildirFolder(".Clients.VIP"); n != "Clients/VIP" || role != "custom" {
		t.Fatalf("expected .Clients.VIP -> Clients/VIP/custom, got %s/%s", n, role)
	}

	rawEmail := "From: a@test\nSubject: Gzip Test\nMessage-ID: <gz-1@acme.test>\nDate: Mon, 01 Jan 2024 12:00:00 +0000\n\nBody line 1\nBody line 2\n"
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte(rawEmail))
	_ = zw.Close()

	norm, msgID, dt, err := DecodeAndNormalizeMIME(gzBuf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if msgID != "<gz-1@acme.test>" || dt.IsZero() {
		t.Fatalf("expected Message-ID & Date extracted, got %q / %v", msgID, dt)
	}
	if !bytes.Contains(norm, []byte("\r\nBody line 1\r\n")) {
		t.Fatalf("expected LF -> CRLF normalization, got:\n%s", string(norm))
	}
}

func TestExtractRoundcubeSQLiteAndParity(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "alice.rcube.db")
	sq, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE users (user_id INTEGER PRIMARY KEY, username TEXT);`,
		`CREATE TABLE identities (identity_id INTEGER PRIMARY KEY, user_id INTEGER, del INTEGER DEFAULT 0, standard INTEGER DEFAULT 0, name TEXT, email TEXT, "reply-to" TEXT, bcc TEXT, signature TEXT, html_signature INTEGER DEFAULT 0);`,
		`CREATE TABLE contacts (contact_id INTEGER PRIMARY KEY, user_id INTEGER, del INTEGER DEFAULT 0, name TEXT, email TEXT, firstname TEXT, surname TEXT, vcard TEXT);`,
		`CREATE TABLE contactgroups (contactgroup_id INTEGER PRIMARY KEY, user_id INTEGER, del INTEGER DEFAULT 0, name TEXT);`,
		`CREATE TABLE contactgroupmembers (contactgroup_id INTEGER, contact_id INTEGER);`,
		`INSERT INTO users VALUES (1, 'alice@acme.test');`,
		`INSERT INTO identities VALUES (1, 1, 0, 1, 'Alice Primary', 'alice@acme.test', 'support@acme.test', '', '<p>Sig</p>', 1);`,
		`INSERT INTO contacts VALUES (10, 1, 0, 'Bob Boss', 'bob@corp.test', 'Bob', 'Boss', '');`,
		`INSERT INTO contactgroups VALUES (5, 1, 0, 'Vendors');`,
		`INSERT INTO contactgroupmembers VALUES (5, 10);`,
	}
	for _, s := range stmts {
		if _, err := sq.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	vcardData := "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:rc-uid-10\r\nFN:Bob Boss\r\nTEL;TYPE=CELL:+1555000999\r\nORG:Corp Ltd\r\nEND:VCARD"
	if _, err := sq.Exec(`UPDATE contacts SET vcard = ? WHERE contact_id = 10`, vcardData); err != nil {
		t.Fatal(err)
	}
	_ = sq.Close()

	idents, contacts, err := ExtractRoundcubeSQLiteFile(context.Background(), dbPath, "alice@acme.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(idents) != 1 || idents[0].Name != "Alice Primary" || !idents[0].HTMLSignature {
		t.Fatalf("unexpected identities: %+v", idents)
	}
	if got := CountSignatures(idents); got != 1 {
		t.Fatalf("expected 1 non-empty signature, got %d", got)
	}
	if got := CountSignatures([]RoundcubeIdentity{
		{Name: "Default", Email: "a@acme.test", Signature: "", HTMLSignature: false},
		{Name: "EmptySpaces", Email: "a@acme.test", Signature: "  \n\t ", HTMLSignature: false},
		{Name: "EmptyHTML", Email: "a@acme.test", Signature: "<p><br></p><p>&nbsp;</p>", HTMLSignature: true},
	}); got != 0 {
		t.Fatalf("expected 0 signatures for blank/empty HTML identities, got %d", got)
	}
	if got := CountSignatures([]RoundcubeIdentity{
		{Name: "LogoSig", Email: "a@acme.test", Signature: `<p><img src="https://acme.test/logo.png"></p>`, HTMLSignature: true},
	}); got != 1 {
		t.Fatalf("expected image-only HTML signature to count as 1, got %d", got)
	}
	if len(contacts) != 1 || contacts[0].UID != "rc-uid-10" || len(contacts[0].Groups) != 1 || contacts[0].Groups[0] != "Vendors" || contacts[0].Phones[0].Value != "+1555000999" {
		t.Fatalf("unexpected contacts: %+v", contacts)
	}

	parity, tot := ComputeFolderParity(
		[]MaildirFolder{
			{MaildirRel: "", IMAPName: "INBOX", Role: "inbox", MsgCount: 42},
			{MaildirRel: ".Sent", IMAPName: "Sent Items", Role: "sent", MsgCount: 15},
		},
		[]stalwart.AccountMailboxSummary{
			{ID: "a", Name: "Inbox", Role: "inbox", TotalEmails: 42},
			{ID: "e", Name: "Sent Items", Role: "sent", TotalEmails: 15},
		},
	)
	if tot != 57 || len(parity) != 2 || !parity[0].Matched || !parity[1].Matched {
		t.Fatalf("parity check failed: tot=%d parity=%+v", tot, parity)
	}
}

func TestLiveTelemetryAndWorkerProgress(t *testing.T) {
	store := NewTelemetryStore()
	runID := uuid.New()
	store.StartRun(runID, "migrate", 2, 3, 1000, 10*1024*1024)
	store.SetPhase(runID, "provisioning", "Provisioning Domains & DKIM", "Provisioning acme.test (1/2)...")
	store.SetDomainsProgress(runID, 1, 2, "Provisioned acme.test")
	store.AddEvent(runID, "ok", "domain", "Provisioned acme.test")
	store.SetPhase(runID, "streaming", "Streaming IMAP Mail (2 workers)", "Launching workers")

	store.UpsertWorker(runID, WorkerProgress{
		Email:         "bob@acme.test",
		Domain:        "acme.test",
		Stage:         "streaming_mail",
		Folder:        "INBOX",
		FolderCurrent: 40,
		FolderTotal:   100,
		MailboxSynced: 40,
		MailboxTotal:  200,
		Pct:           20,
		Step:          "Streaming INBOX (40/100)",
	})
	store.UpsertWorker(runID, WorkerProgress{
		Email:         "alice@acme.test",
		Domain:        "acme.test",
		Stage:         "streaming_mail",
		Folder:        "Sent Items",
		FolderCurrent: 100,
		FolderTotal:   200,
		MailboxSynced: 100,
		MailboxTotal:  300,
		Pct:           33,
		Step:          "Streaming Sent Items (100/200)",
	})
	store.UpdateAggregateProgress(runID, 1, 140, 10, 0, 204800, "alice@acme.test · Streaming Sent Items")

	snap := store.Snapshot(runID)
	if snap == nil || !snap.Active || snap.Phase != "streaming" {
		t.Fatalf("unexpected telemetry snapshot: %+v", snap)
	}
	if len(snap.ActiveWorkers) != 2 || snap.ActiveWorkers[0].Email != "alice@acme.test" || snap.ActiveWorkers[1].Email != "bob@acme.test" {
		t.Fatalf("expected deterministic sorted active workers, got %+v", snap.ActiveWorkers)
	}
	if snap.SyncedMessages != 140 || snap.TotalMessages != 1000 || len(snap.Events) != 1 {
		t.Fatalf("unexpected aggregate counters: synced=%d total=%d events=%d", snap.SyncedMessages, snap.TotalMessages, len(snap.Events))
	}

	store.RemoveWorker(runID, "alice@acme.test")
	store.FinishRun(runID, "completed", "Migration completed", "Completed")
	done := store.Snapshot(runID)
	if done == nil || done.Active || len(done.ActiveWorkers) != 0 || done.ETASeconds != 0 {
		t.Fatalf("expected clean FinishRun snapshot, got %+v", done)
	}
}

func TestEvaluateDomainRollup(t *testing.T) {
	// Untouched pending domain must be skipped rather than marked failed during single-mailbox retry
	skip, _, _, _, isErr := evaluateDomainRollup(db.MigrationDomain{Selected: true, Status: "pending"}, 3, 0, 0)
	if !skip || isErr {
		t.Fatalf("expected untouched pending domain to be skipped, got skip=%v isErr=%v", skip, isErr)
	}

	// Provisioned domain with zero synced mailboxes must fail
	skip, st, errMsg, _, isErr := evaluateDomainRollup(db.MigrationDomain{Selected: true, Status: "provisioning"}, 3, 0, 0)
	if skip || st != "failed" || errMsg == "" || !isErr {
		t.Fatalf("expected failed status for provisioned domain with 0 synced mailboxes, got skip=%v st=%s err=%s isErr=%v", skip, st, errMsg, isErr)
	}

	// Forwarder-only domain with 0 mailboxes must complete
	skip, st, _, done, _ := evaluateDomainRollup(db.MigrationDomain{Selected: true, Status: "provisioning"}, 0, 0, 0)
	if skip || st != "completed" || !done {
		t.Fatalf("expected forwarder-only domain to complete, got skip=%v st=%s done=%v", skip, st, done)
	}
}

func TestRefreshFolderParityFlagsNewSourceMail(t *testing.T) {
	prev := []FolderParity{
		{SourceFolder: "INBOX", TargetFolder: "Inbox", Role: "inbox", SourceCount: 300, TargetCount: 300, Matched: true},
		{SourceFolder: ".Sent", TargetFolder: "Sent Items", Role: "sent", SourceCount: 62, TargetCount: 62, Matched: true},
	}
	freshSource := []MaildirFolder{
		{MaildirRel: "", IMAPName: "INBOX", Role: "inbox", MsgCount: 303, SizeBytes: 102400},
		{MaildirRel: ".Sent", IMAPName: "Sent", Role: "sent", MsgCount: 62, SizeBytes: 20480},
	}
	got := RefreshFolderParity(prev, freshSource)
	if len(got) != 2 {
		t.Fatalf("expected 2 folder parity entries, got %d", len(got))
	}
	if got[0].SourceFolder != "INBOX" || got[0].TargetFolder != "Inbox" || got[0].SourceCount != 303 || got[0].TargetCount != 300 || got[0].Matched {
		t.Fatalf("expected INBOX parity to flip unmatched on +3 new source msgs, got %+v", got[0])
	}
	if got[1].TargetFolder != "Sent Items" || !got[1].Matched {
		t.Fatalf("expected Sent Items parity to remain matched, got %+v", got[1])
	}
}

func TestStreamPrefetchedMessages(t *testing.T) {
	t.Run("preserves every message, error, fallback date, and overlaps reads", func(t *testing.T) {
		const total = 18
		jobs := make([]maildirReadJob, total)
		fallback := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
		for i := 0; i < total; i++ {
			jobs[i] = maildirReadJob{
				name:     fmt.Sprintf("msg-%d", i),
				baseKey:  fmt.Sprintf("base-%d", i),
				fullFile: fmt.Sprintf("/mail/%d", i),
				modTime:  fallback,
				dedupKey: fmt.Sprintf("|base-%d", i),
			}
		}

		var inFlight atomic.Int32
		var maxInFlight atomic.Int32
		hdrTime := time.Date(2024, 6, 7, 8, 9, 10, 0, time.UTC)

		resCh, stop := streamPrefetchedMessages(context.Background(), jobs, 6, func(j maildirReadJob) ([]byte, string, time.Time, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			time.Sleep(12 * time.Millisecond)

			if j.baseKey == "base-5" {
				return nil, "", time.Time{}, errors.New("read failed")
			}
			if j.baseKey == "base-7" {
				return []byte("body-7"), "<id-7@test>", time.Time{}, nil
			}
			return []byte("body-" + j.baseKey), "<" + j.baseKey + "@test>", hdrTime, nil
		})
		defer stop()

		seen := make(map[string]prefetchedMaildirMsg, total)
		for res := range resCh {
			if _, dup := seen[res.job.baseKey]; dup {
				t.Fatalf("duplicate message result for %s", res.job.baseKey)
			}
			seen[res.job.baseKey] = res
		}
		if len(seen) != total {
			t.Fatalf("expected %d results, got %d", total, len(seen))
		}
		if maxInFlight.Load() < 2 {
			t.Fatalf("expected concurrent prefetching (maxInFlight >= 2), got %d", maxInFlight.Load())
		}
		if seen["base-5"].err == nil {
			t.Fatalf("expected read error for base-5")
		}
		if !seen["base-7"].internalDate.Equal(fallback) {
			t.Fatalf("expected fallback modTime %v for base-7, got %v", fallback, seen["base-7"].internalDate)
		}
		if !seen["base-0"].internalDate.Equal(hdrTime) {
			t.Fatalf("expected header date %v for base-0, got %v", hdrTime, seen["base-0"].internalDate)
		}
	})

	t.Run("stops cleanly on cancellation without hanging", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		jobs := make([]maildirReadJob, 50)
		for i := range jobs {
			jobs[i] = maildirReadJob{name: fmt.Sprintf("m-%d", i), baseKey: fmt.Sprintf("k-%d", i)}
		}
		resCh, stop := streamPrefetchedMessages(ctx, jobs, 6, func(j maildirReadJob) ([]byte, string, time.Time, error) {
			time.Sleep(15 * time.Millisecond)
			return []byte("x"), "", time.Now(), nil
		})
		// Read one item then cancel immediately without draining the rest.
		<-resCh
		cancel()
		done := make(chan struct{})
		go func() {
			stop()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("streamPrefetchedMessages stop() blocked after cancel")
		}
	})
}

func TestShouldIncludeDiscoveredMailbox(t *testing.T) {
	if !shouldIncludeDiscoveredMailbox(true, 0) {
		t.Fatal("expected active shadow account with 0 messages to be included")
	}
	if shouldIncludeDiscoveredMailbox(false, 0) {
		t.Fatal("expected leftover directory without shadow entry and 0 messages to be skipped")
	}
	if !shouldIncludeDiscoveredMailbox(false, 12) {
		t.Fatal("expected orphaned Maildir without shadow entry but with archived messages to be preserved")
	}
}
