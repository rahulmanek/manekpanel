package cpanel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/pkg/sftp"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
	"golang.org/x/crypto/bcrypt"
)

// Engine manages cPanel/Roundcube provisioning, Maildir-to-Stalwart IMAP sync,
// JMAP profile import, folder parity verification, and incremental delta syncs.
type Engine struct {
	Store       *db.Store
	Box         *crypto.Box
	Stalwart    *stalwart.Client
	TenantID    uuid.UUID
	SyncRouting func(ctx context.Context)
	Broadcast   func(event string, payload map[string]any)
	Telemetry   *TelemetryStore
}

type mailboxLiveSync struct {
	mu           sync.Mutex
	totalTarget  int64
	mbSynced     map[uuid.UUID]int64
	mbBytes      map[uuid.UUID]int64
	mbSkipped    map[uuid.UUID]int64
	mbFailed     map[uuid.UUID]int64
	lastDBUpdate time.Time
}

func newMailboxLiveSync(selected []db.MigrationMailbox) *mailboxLiveSync {
	t := &mailboxLiveSync{
		mbSynced:  make(map[uuid.UUID]int64, len(selected)),
		mbBytes:   make(map[uuid.UUID]int64, len(selected)),
		mbSkipped: make(map[uuid.UUID]int64, len(selected)),
		mbFailed:  make(map[uuid.UUID]int64, len(selected)),
	}
	for _, mb := range selected {
		t.totalTarget += int64(mb.SourceMsgCount)
		t.mbSynced[mb.ID] = int64(mb.SyncedMsgCount)
	}
	return t
}

func (t *mailboxLiveSync) totals() (aggSynced, aggSkipped, aggFailed, aggBytes int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, v := range t.mbSynced {
		aggSynced += v
	}
	for _, v := range t.mbSkipped {
		aggSkipped += v
	}
	for _, v := range t.mbFailed {
		aggFailed += v
	}
	for _, v := range t.mbBytes {
		aggBytes += v
	}
	return aggSynced, aggSkipped, aggFailed, aggBytes
}

func (t *mailboxLiveSync) record(mbID uuid.UUID, synced, skipped, failed, bytesDone int64) (aggSynced, aggSkipped, aggFailed, aggBytes int64, shouldFlushDB bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.mbSynced[mbID] = synced
	t.mbSkipped[mbID] = skipped
	t.mbFailed[mbID] = failed
	t.mbBytes[mbID] = bytesDone
	for _, v := range t.mbSynced {
		aggSynced += v
	}
	for _, v := range t.mbSkipped {
		aggSkipped += v
	}
	for _, v := range t.mbFailed {
		aggFailed += v
	}
	for _, v := range t.mbBytes {
		aggBytes += v
	}
	if time.Since(t.lastDBUpdate) >= 1200*time.Millisecond {
		t.lastDBUpdate = time.Now()
		shouldFlushDB = true
	}
	return aggSynced, aggSkipped, aggFailed, aggBytes, shouldFlushDB
}

// ExecuteRun executes Pass 1 full migration or Pass 2 Post-MX Final Delta Sync across selected domains/mailboxes.
func (e *Engine) ExecuteRun(ctx context.Context, runID uuid.UUID, isDelta bool) error {
	run, err := e.Store.Q.GetMigrationRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("load migration run: %w", err)
	}
	if run.Status == "finalized" || len(run.SshSecretEnc) == 0 {
		return fmt.Errorf("source SSH credentials have been wiped; run is finalized")
	}

	mode := "migrate"
	runState := "running"
	stepLabel := "Dialing source server over SSH..."
	if isDelta {
		mode = "delta"
		runState = "delta_running"
		stepLabel = "Connecting for Post-MX Final Delta Sync..."
	}
	now := time.Now()
	e.Telemetry.StartRun(run.ID, mode, run.SelectedDomains, run.SelectedMailboxes, run.TotalSourceMessages, run.TotalSourceBytes)
	e.Telemetry.SetPhase(run.ID, "connecting", "Connecting to source server", fmt.Sprintf("Opening SSH session to %s@%s:%d...", run.SourceUser, run.SourceHost, run.SourcePort))
	e.Telemetry.AddEvent(run.ID, "info", "ssh", fmt.Sprintf("Initiating %s session to %s:%d", mode, run.SourceHost, run.SourcePort))

	_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
		ID:          run.ID,
		Status:      runState,
		CurrentStep: stepLabel,
		StartedAt:   pgtype.Timestamptz{Time: now, Valid: true},
	})
	e.emit(run.ID, "migration.progress", map[string]any{"status": runState, "step": stepLabel})

	sshCfg, err := e.DecryptRunConn(run)
	if err != nil {
		e.failRun(ctx, run.ID, err.Error())
		return err
	}

	sshCli, err := ConnectSSH(ctx, sshCfg)
	if err != nil {
		e.failRun(ctx, run.ID, err.Error())
		return err
	}
	defer sshCli.Close()
	e.Telemetry.AddEvent(run.ID, "ok", "ssh", fmt.Sprintf("SSH/SFTP tunnel ready (%s:%d)", sshCfg.Host, sshCfg.Port))

	domains, err := e.Store.Q.ListMigrationDomains(ctx, run.ID)
	if err != nil {
		e.failRun(ctx, run.ID, err.Error())
		return err
	}
	mailboxes, err := e.Store.Q.ListMigrationMailboxesByRun(ctx, run.ID)
	if err != nil {
		e.failRun(ctx, run.ID, err.Error())
		return err
	}

	domByID := make(map[uuid.UUID]db.MigrationDomain, len(domains))
	mbEmailSetByDom := make(map[uuid.UUID]map[string]bool)
	for _, d := range domains {
		domByID[d.ID] = d
		mbEmailSetByDom[d.ID] = make(map[string]bool)
	}
	for _, mb := range mailboxes {
		if set, ok := mbEmailSetByDom[mb.MigrationDomainID]; ok {
			set[strings.ToLower(mb.Email)] = true
		}
	}

	// Phase A: Provision selected domains, DKIM, aliases, mailboxes, rules & outbound routing
	var selDomains []db.MigrationDomain
	for _, dom := range domains {
		if dom.Selected {
			selDomains = append(selDomains, dom)
		}
	}
	var selMsgsTotal, selBytesTotal int64
	var selMbCount int32
	for _, mb := range mailboxes {
		dom := domByID[mb.MigrationDomainID]
		if mb.Selected && dom.Selected {
			selMbCount++
			selMsgsTotal += int64(mb.SourceMsgCount)
			selBytesTotal += mb.SourceSizeBytes
		}
	}
	e.Telemetry.SetRunTotals(run.ID, int32(len(selDomains)), selMbCount, selMsgsTotal, selBytesTotal)
	e.Telemetry.SetPhase(run.ID, "provisioning", "Provisioning Domains & DKIM", fmt.Sprintf("Preparing %d domain(s) and %d mailbox(es) in Stalwart & PostgreSQL", len(selDomains), selMbCount))

	overlapForwarders := make(map[string][]string) // mailbox email -> copy targets
	for idx, dom := range selDomains {
		stepMsg := fmt.Sprintf("Provisioning domain %s & DKIM (%d/%d)...", dom.DomainName, idx+1, len(selDomains))
		e.Telemetry.SetDomainsProgress(run.ID, int32(idx), int32(len(selDomains)), stepMsg)
		_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
			ID:          run.ID,
			Status:      runState,
			CurrentStep: stepMsg,
		})
		_ = e.Store.Q.UpdateMigrationDomainExecution(ctx, db.UpdateMigrationDomainExecutionParams{
			ID:     dom.ID,
			Status: "provisioning",
		})
		localDomID, ovMap, dErr := e.ensureDomainProvisioned(ctx, dom, mbEmailSetByDom[dom.ID])
		if dErr != nil {
			_ = e.Store.Q.UpdateMigrationDomainExecution(ctx, db.UpdateMigrationDomainExecutionParams{
				ID:        dom.ID,
				Status:    "failed",
				LastError: dErr.Error(),
			})
			e.Telemetry.AddEvent(run.ID, "error", "domain", fmt.Sprintf("Domain %s provisioning failed: %v", dom.DomainName, dErr))
			continue
		}
		_ = e.Store.Q.UpdateMigrationDomainExecution(ctx, db.UpdateMigrationDomainExecutionParams{
			ID:            dom.ID,
			LocalDomainID: pgtype.UUID{Bytes: localDomID, Valid: true},
			Status:        "provisioning",
		})
		dom.LocalDomainID = pgtype.UUID{Bytes: localDomID, Valid: true}
		domByID[dom.ID] = dom
		for k, v := range ovMap {
			overlapForwarders[k] = append(overlapForwarders[k], v...)
		}
		e.Telemetry.SetDomainsProgress(run.ID, int32(idx+1), int32(len(selDomains)), fmt.Sprintf("Provisioned %s (%d/%d)", dom.DomainName, idx+1, len(selDomains)))
		e.Telemetry.AddEvent(run.ID, "ok", "domain", fmt.Sprintf("Provisioned %s (DKIM + %d aliases)", dom.DomainName, dom.AliasCount))
	}

	var mbProvQueue []db.MigrationMailbox
	for _, mb := range mailboxes {
		dom := domByID[mb.MigrationDomainID]
		if !mb.Selected || !dom.Selected || !dom.LocalDomainID.Valid {
			continue // Preserve status of unselected mailboxes (e.g. previously completed clients)
		}
		mbProvQueue = append(mbProvQueue, mb)
	}
	selectedMbs := make([]db.MigrationMailbox, 0, len(mbProvQueue))
	var lastProvTick time.Time
	for idx, mb := range mbProvQueue {
		dom := domByID[mb.MigrationDomainID]
		stepMsg := fmt.Sprintf("Creating mailbox %s (%d/%d)...", mb.Email, idx+1, len(mbProvQueue))
		if idx == 0 || time.Since(lastProvTick) >= 350*time.Millisecond || idx == len(mbProvQueue)-1 {
			lastProvTick = time.Now()
			e.Telemetry.SetPhase(run.ID, "provisioning", "Creating Mailboxes & Credentials", stepMsg)
			_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
				ID:          run.ID,
				Status:      runState,
				CurrentStep: stepMsg,
			})
		}
		localMb, pErr := e.ensureMailboxProvisioned(ctx, dom, mb, overlapForwarders[strings.ToLower(mb.Email)])
		if pErr != nil {
			_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
				ID:          mb.ID,
				Status:      "failed",
				CurrentStep: "Provision failed",
				LastError:   pErr.Error(),
			})
			e.Telemetry.AddEvent(run.ID, "error", "mailbox", fmt.Sprintf("Mailbox %s provision failed: %v", mb.Email, pErr))
			continue
		}
		mb.LocalMailboxID = pgtype.UUID{Bytes: localMb.ID, Valid: true}
		selectedMbs = append(selectedMbs, mb)
	}
	if len(selectedMbs) > 0 {
		e.Telemetry.AddEvent(run.ID, "ok", "mailbox", fmt.Sprintf("Provisioned %d mailbox(es) and inbox rules", len(selectedMbs)))
	}

	if e.SyncRouting != nil {
		e.Telemetry.SetPhase(run.ID, "provisioning", "Synchronizing Routing Policies", "Updating Stalwart outbound SMTP & relay routing map...")
		_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
			ID:          run.ID,
			Status:      runState,
			CurrentStep: "Synchronizing outbound SMTP routing policies...",
		})
		e.SyncRouting(ctx)
		e.Telemetry.AddEvent(run.ID, "info", "routing", "Stalwart outbound SMTP routing rules synchronized")
	}

	// Phase B: Stream emails + JMAP profiles with bounded 4-worker concurrency sharing 1 SSH connection.
	var completedCount atomic.Int32
	var failedCount atomic.Int32
	var totalSynced atomic.Int64

	if len(selectedMbs) > 0 {
		workers := 4
		if len(selectedMbs) < workers {
			workers = len(selectedMbs)
		}
		streamStep := fmt.Sprintf("Launching %d IMAP stream worker(s) across %d mailbox(es)...", workers, len(selectedMbs))
		e.Telemetry.SetPhase(run.ID, "streaming", fmt.Sprintf("Streaming IMAP Mail (%d workers)", workers), streamStep)
		e.Telemetry.AddEvent(run.ID, "info", "maildir", streamStep)
		_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
			ID:                 run.ID,
			Status:             runState,
			CurrentStep:        streamStep,
			CompletedMailboxes: 0,
			FailedMailboxes:    0,
			SyncedMessages:     0,
		})
		e.emit(run.ID, "migration.progress", map[string]any{"status": runState, "step": streamStep})

		liveTracker := newMailboxLiveSync(selectedMbs)
		ch := make(chan db.MigrationMailbox, len(selectedMbs))
		for _, mb := range selectedMbs {
			ch <- mb
		}
		close(ch)

		var wg sync.WaitGroup

		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sftpCli, sErr := sftp.NewClient(sshCli.Client, sftp.UseConcurrentReads(true))
				if sErr != nil {
					for mb := range ch {
						failedCount.Add(1)
						_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
							ID:          mb.ID,
							Status:      "failed",
							CurrentStep: "SFTP open failed",
							LastError:   sErr.Error(),
						})
						e.Telemetry.AddEvent(run.ID, "error", "ssh", fmt.Sprintf("SFTP worker failed on %s: %v", mb.Email, sErr))
					}
					return
				}
				defer sftpCli.Close()

				for mb := range ch {
					if ctx.Err() != nil {
						return
					}
					onLive := func(mbID uuid.UUID, synced, skipped, failed, bytesDone int64, wp WorkerProgress) {
						e.Telemetry.UpsertWorker(run.ID, wp)
						aggS, aggSk, aggF, aggB, flushDB := liveTracker.record(mbID, synced, skipped, failed, bytesDone)
						doneMbs := completedCount.Load() + failedCount.Load()
						detail := fmt.Sprintf("%s · %s", wp.Email, wp.Step)
						e.Telemetry.UpdateAggregateProgress(run.ID, doneMbs, aggS, aggSk, aggF, aggB, detail)
						if flushDB {
							runStep := fmt.Sprintf("Streaming %d active · %d/%d messages", len(selectedMbs)-int(doneMbs), aggS, liveTracker.totalTarget)
							_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
								ID:                 run.ID,
								Status:             runState,
								CurrentStep:        runStep,
								CompletedMailboxes: completedCount.Load(),
								FailedMailboxes:    failedCount.Load(),
								SyncedMessages:     aggS,
							})
							e.emit(run.ID, "migration.progress", map[string]any{
								"status":    runState,
								"step":      runStep,
								"mailbox":   mb.Email,
								"synced":    aggS,
								"total":     liveTracker.totalTarget,
								"completed": completedCount.Load(),
								"failed":    failedCount.Load(),
							})
						}
					}

					synced, mErr := e.syncOneMailboxWithHooks(ctx, sftpCli, mb, isDelta, run.ID, onLive)
					e.Telemetry.RemoveWorker(run.ID, mb.Email)
					totalSynced.Add(synced)
					if mErr != nil {
						failedCount.Add(1)
					} else {
						completedCount.Add(1)
					}
					aggS, aggSk, aggF, aggB := liveTracker.totals()
					doneTotal := completedCount.Load() + failedCount.Load()
					runStep := fmt.Sprintf("Synced %d/%d mailboxes · %d/%d messages", doneTotal, len(selectedMbs), aggS, liveTracker.totalTarget)
					_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
						ID:                 run.ID,
						Status:             runState,
						CurrentStep:        runStep,
						CompletedMailboxes: completedCount.Load(),
						FailedMailboxes:    failedCount.Load(),
						SyncedMessages:     aggS,
					})
					e.Telemetry.UpdateAggregateProgress(run.ID, doneTotal, aggS, aggSk, aggF, aggB, runStep)
					e.emit(run.ID, "migration.progress", map[string]any{
						"mailbox":   mb.Email,
						"completed": completedCount.Load(),
						"failed":    failedCount.Load(),
						"total":     len(selectedMbs),
					})
				}
			}()
		}
		wg.Wait()
	}

	// Phase C: Update domain and run statuses
	e.rollupStatuses(ctx, run.ID)
	e.emit(run.ID, "migration.finished", map[string]any{"status": "done"})
	return nil
}

func evaluateDomainRollup(dom db.MigrationDomain, totalMbs, okMbs, failedMbs int) (skip bool, nextStatus, lastErr string, isDone, isErr bool) {
	if !dom.Selected {
		return true, "", "", false, false
	}
	// Never falsely fail an untouched pending domain when retrying a single mailbox on another domain.
	if dom.Status == "pending" && okMbs == 0 && failedMbs == 0 {
		return true, "", "", false, false
	}
	if failedMbs > 0 && okMbs > 0 {
		return false, "partial_failed", "", true, false
	}
	if failedMbs > 0 {
		return false, "failed", "", false, true
	}
	if totalMbs > 0 && okMbs == 0 {
		return false, "failed", "No mailboxes were synced for this domain", false, true
	}
	return false, "completed", "", true, false
}

func (e *Engine) rollupStatuses(ctx context.Context, runID uuid.UUID) {
	domains, _ := e.Store.Q.ListMigrationDomains(ctx, runID)
	updatedMbs, _ := e.Store.Q.ListMigrationMailboxesByRun(ctx, runID)

	domOK := map[uuid.UUID]int{}
	domFail := map[uuid.UUID]int{}
	domTotal := map[uuid.UUID]int{}
	var aggCompleted, aggFailed int32
	var aggSynced int64
	for _, mb := range updatedMbs {
		domTotal[mb.MigrationDomainID]++
		aggSynced += int64(mb.SyncedMsgCount)
		if mb.Status == "completed" {
			aggCompleted++
			domOK[mb.MigrationDomainID]++
		} else if mb.Status == "failed" {
			aggFailed++
			domFail[mb.MigrationDomainID]++
		}
	}

	var domErrCount, domDoneCount int
	for _, dom := range domains {
		skip, st, lastErr, done, countErr := evaluateDomainRollup(dom, domTotal[dom.ID], domOK[dom.ID], domFail[dom.ID])
		if skip {
			continue
		}
		if done {
			domDoneCount++
		}
		if countErr {
			domErrCount++
		}
		_ = e.Store.Q.UpdateMigrationDomainExecution(ctx, db.UpdateMigrationDomainExecutionParams{
			ID:        dom.ID,
			Status:    st,
			LastError: lastErr,
		})
	}

	finalStatus := "completed"
	finalStep := fmt.Sprintf("Completed (%d mailboxes synced, 0 failures)", aggCompleted)
	if aggCompleted == 0 && domDoneCount > 0 {
		finalStep = fmt.Sprintf("Completed (%d domain(s) provisioned, 0 failures)", domDoneCount)
	}
	if aggFailed > 0 && aggCompleted > 0 {
		finalStatus = "partial_failed"
		finalStep = fmt.Sprintf("Completed with %d failed mailbox(es) ready for retry", aggFailed)
	} else if aggFailed > 0 || domErrCount > 0 {
		finalStatus = "failed"
		if aggFailed > 0 {
			finalStep = fmt.Sprintf("Migration failed across %d mailbox(es)", aggFailed)
		} else {
			finalStep = "Migration ended without syncing selected mailboxes"
		}
	}
	finTime := time.Now()
	_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
		ID:                 runID,
		Status:             finalStatus,
		CurrentStep:        finalStep,
		CompletedMailboxes: aggCompleted,
		FailedMailboxes:    aggFailed,
		SyncedMessages:     aggSynced,
		FinishedAt:         pgtype.Timestamptz{Time: finTime, Valid: true},
	})
	finPhase := "completed"
	finLevel := "ok"
	if finalStatus == "failed" || finalStatus == "partial_failed" {
		finPhase = finalStatus
		finLevel = "warn"
		if finalStatus == "failed" {
			finLevel = "error"
		}
	}
	e.Telemetry.AddEvent(runID, finLevel, "migration", finalStep)
	e.Telemetry.FinishRun(runID, finPhase, "Migration "+strings.ReplaceAll(finalStatus, "_", " "), finalStep)
}

// RetryMailbox retries provisioning, IMAP mail streaming, and JMAP profile sync for a single failed/pending/completed mailbox.
func (e *Engine) RetryMailbox(ctx context.Context, runID, mailboxID uuid.UUID) (int64, error) {
	run, err := e.Store.Q.GetMigrationRun(ctx, runID)
	if err != nil {
		return 0, err
	}
	if len(run.SshSecretEnc) == 0 {
		return 0, fmt.Errorf("source SSH credentials wiped; run is finalized")
	}
	mb, err := e.Store.Q.GetMigrationMailbox(ctx, mailboxID)
	if err != nil {
		return 0, err
	}
	dom, err := e.Store.Q.GetMigrationDomain(ctx, mb.MigrationDomainID)
	if err != nil {
		return 0, err
	}

	e.Telemetry.StartRun(runID, "delta", 1, 1, int64(mb.SourceMsgCount), mb.SourceSizeBytes)
	e.Telemetry.SetPhase(runID, "connecting", "Delta Sync Mailbox", fmt.Sprintf("Connecting to %s for %s...", run.SourceHost, mb.Email))
	e.Telemetry.AddEvent(runID, "info", "mailbox", fmt.Sprintf("Single-mailbox delta sync started for %s", mb.Email))

	sshCfg, err := e.DecryptRunConn(run)
	if err != nil {
		e.Telemetry.AddEvent(runID, "error", "ssh", err.Error())
		e.Telemetry.FinishRun(runID, "failed", "Mailbox Delta Failed", err.Error())
		return 0, err
	}
	sshCli, err := ConnectSSH(ctx, sshCfg)
	if err != nil {
		e.Telemetry.AddEvent(runID, "error", "ssh", err.Error())
		e.Telemetry.FinishRun(runID, "failed", "Mailbox Delta Failed", err.Error())
		return 0, err
	}
	defer sshCli.Close()

	allMbs, _ := e.Store.Q.ListMigrationMailboxesByDomain(ctx, dom.ID)
	mbEmailSet := make(map[string]bool, len(allMbs))
	for _, x := range allMbs {
		mbEmailSet[strings.ToLower(x.Email)] = true
	}
	e.Telemetry.SetPhase(runID, "provisioning", "Verifying Account & Routing", fmt.Sprintf("Checking domain %s & account %s", dom.DomainName, mb.Email))
	localDomID, ovMap, err := e.ensureDomainProvisioned(ctx, dom, mbEmailSet)
	if err != nil {
		e.Telemetry.AddEvent(runID, "error", "domain", err.Error())
		e.Telemetry.FinishRun(runID, "failed", "Mailbox Delta Failed", err.Error())
		return 0, err
	}
	dom.LocalDomainID = pgtype.UUID{Bytes: localDomID, Valid: true}
	_ = e.Store.Q.UpdateMigrationDomainExecution(ctx, db.UpdateMigrationDomainExecutionParams{
		ID:            dom.ID,
		LocalDomainID: pgtype.UUID{Bytes: localDomID, Valid: true},
		Status:        "provisioning",
	})

	localMb, err := e.ensureMailboxProvisioned(ctx, dom, mb, ovMap[strings.ToLower(mb.Email)])
	if err != nil {
		e.Telemetry.AddEvent(runID, "error", "mailbox", err.Error())
		e.Telemetry.FinishRun(runID, "failed", "Mailbox Delta Failed", err.Error())
		return 0, err
	}
	mb.LocalMailboxID = pgtype.UUID{Bytes: localMb.ID, Valid: true}
	if e.SyncRouting != nil {
		e.SyncRouting(ctx)
	}

	e.Telemetry.SetPhase(runID, "streaming", "Delta Syncing Mailbox", fmt.Sprintf("Scanning %s for new messages...", mb.Email))
	onLive := func(_ uuid.UUID, synced, skipped, failed, bytesDone int64, wp WorkerProgress) {
		e.Telemetry.UpsertWorker(runID, wp)
		e.Telemetry.UpdateAggregateProgress(runID, 0, synced, skipped, failed, bytesDone, fmt.Sprintf("%s · %s", wp.Email, wp.Step))
	}
	newSynced, err := e.syncOneMailboxWithHooks(ctx, sshCli.SFTP, mb, true, runID, onLive)
	e.Telemetry.RemoveWorker(runID, mb.Email)
	e.rollupStatuses(ctx, runID)
	return newSynced, err
}

func (e *Engine) ensureDomainProvisioned(ctx context.Context, dom db.MigrationDomain, mbEmails map[string]bool) (uuid.UUID, map[string][]string, error) {
	overlap := make(map[string][]string)

	var domID uuid.UUID
	var domName string
	var privPEM string
	var catchAll, mailRouting, dkimSel string

	existing, err := e.Store.Q.GetDomainByName(ctx, dom.DomainName)
	if err == nil {
		if existing.DeletedAt.Valid {
			return uuid.Nil, nil, fmt.Errorf("domain %q is currently in Trash on target panel; restore or purge it first", dom.DomainName)
		}
		domID = existing.ID
		domName = existing.Name
		catchAll = existing.CatchAllEmail
		mailRouting = existing.MailRouting
		dkimSel = existing.DkimSelector
		if len(existing.DkimPrivateEnc) > 0 {
			if dec, dErr := e.Box.Decrypt(existing.DkimPrivateEnc); dErr == nil {
				privPEM = string(dec)
			}
		}
		// Safe merge catch-all if local catch-all was unset
		if catchAll == "" && dom.CatchAllEmail != "" {
			catchAll = dom.CatchAllEmail
			_, _ = e.Store.Q.UpdateDomainSettings(ctx, db.UpdateDomainSettingsParams{
				DomainID:      existing.ID,
				CatchAllEmail: catchAll,
				MailRouting:   mailRouting,
				MtaStsEnabled: existing.MtaStsEnabled,
			})
		}
	} else {
		var pubTXT string
		var encPriv []byte
		dkimSel = strings.TrimSpace(dom.DkimSelector)
		if dkimSel == "" {
			dkimSel = "manekpanel"
		}
		if dom.DkimPublic != "" && len(dom.DkimPrivateEnc) > 0 {
			if dec, dErr := e.Box.Decrypt(dom.DkimPrivateEnc); dErr == nil {
				privPEM = string(dec)
				pubTXT = dom.DkimPublic
				encPriv = dom.DkimPrivateEnc
			}
		}
		if privPEM == "" {
			var gErr error
			privPEM, pubTXT, gErr = cloudflare.GenerateDKIMKeypair()
			if gErr != nil {
				return uuid.Nil, nil, gErr
			}
			var eErr error
			encPriv, eErr = e.Box.Encrypt([]byte(privPEM))
			if eErr != nil {
				return uuid.Nil, nil, eErr
			}
		}
		routing := dom.MailRouting
		if routing != "remote" {
			routing = "local"
		}
		catchAll = dom.CatchAllEmail
		mailRouting = routing
		domRow, cErr := e.Store.Q.CreateDomain(ctx, db.CreateDomainParams{
			TenantID:       e.TenantID,
			Name:           dom.DomainName,
			Status:         "active",
			MailRouting:    routing,
			DkimSelector:   dkimSel,
			DkimPrivateEnc: encPriv,
			DkimPublic:     pubTXT,
			CatchAllEmail:  catchAll,
		})
		if cErr != nil {
			return uuid.Nil, nil, cErr
		}
		domID = domRow.ID
		domName = domRow.Name
		_ = e.Store.Q.LinkWebsitesToDomain(ctx, db.LinkWebsitesToDomainParams{
			DomainID: db.ToPgUUID(&domID),
			Lower:    domName,
		})
		_ = e.Store.Q.LinkSFTPToDomain(ctx, db.LinkSFTPToDomainParams{
			DomainID: db.ToPgUUID(&domID),
			Lower:    domName,
		})
	}

	if e.Stalwart != nil {
		if privPEM != "" {
			if err := e.Stalwart.SyncDKIMSignature(ctx, domName, dkimSel, privPEM); err != nil {
				return uuid.Nil, nil, fmt.Errorf("stalwart sync dkim %s: %w", domName, err)
			}
		}
		if err := e.Stalwart.ConfigureDomain(ctx, domName, catchAll, mailRouting == "remote"); err != nil {
			return uuid.Nil, nil, fmt.Errorf("stalwart configure domain %s: %w", domName, err)
		}
	}

	// Provision aliases & detect mailbox+forwarder overlaps
	var aliases []DiscoveredAlias
	_ = json.Unmarshal(dom.AliasesJson, &aliases)
	existingAliases, _ := e.Store.Q.ListAliasesByDomain(ctx, domID)
	aliasMap := make(map[string]db.Alias, len(existingAliases))
	for _, a := range existingAliases {
		aliasMap[strings.ToLower(a.SourceEmail)] = a
	}

	for _, al := range aliases {
		if al.Type != "forwarder" || len(al.Destinations) == 0 {
			continue
		}
		src := strings.ToLower(strings.TrimSpace(al.SourceEmail))
		if mbEmails[src] {
			// Real mailbox exists at this address; remove any prior colliding standalone alias & route via inbound rule.
			if cur, exists := aliasMap[src]; exists {
				_ = e.Store.Q.DeleteAlias(ctx, cur.ID)
				delete(aliasMap, src)
			}
			overlap[src] = append(overlap[src], al.Destinations...)
			continue
		}
		if cur, exists := aliasMap[src]; exists {
			merged := dedupeStrings(append(cur.DestinationEmails, al.Destinations...))
			_, _ = e.Store.Q.UpdateAlias(ctx, db.UpdateAliasParams{
				ID:                cur.ID,
				DestinationEmails: merged,
				IsActive:          true,
			})
		} else {
			_, _ = e.Store.Q.CreateAlias(ctx, db.CreateAliasParams{
				DomainID:          domID,
				SourceEmail:       src,
				DestinationEmails: al.Destinations,
				IsActive:          true,
			})
		}
		if e.Stalwart != nil {
			_ = e.Stalwart.SyncForwarderAccount(ctx, src, true)
		}
	}

	return domID, overlap, nil
}

func (e *Engine) ensureMailboxProvisioned(ctx context.Context, dom db.MigrationDomain, mb db.MigrationMailbox, overlapDests []string) (db.Mailbox, error) {
	var pwSecret string
	if len(mb.ShadowHashEnc) > 0 {
		if b, err := e.Box.Decrypt(mb.ShadowHashEnc); err == nil {
			pwSecret = string(b)
		}
	}
	isActive := !mb.IsLockedInCpanel && pwSecret != ""

	var arCfg AutoresponderConfig
	_ = json.Unmarshal(mb.AutoresponderJson, &arCfg)

	var localMb db.Mailbox
	existing, err := e.Store.Q.GetMailboxByEmail(ctx, mb.Email)
	if err == nil {
		// Safe Merge: preserve existing account, update routing/quota/autoresponder if changed
		updated, uErr := e.Store.Q.UpdateMailbox(ctx, db.UpdateMailboxParams{
			ID:                   existing.ID,
			QuotaBytes:           mb.QuotaBytes,
			OutboundMode:         mb.OutboundMode,
			RelayProfileID:       mb.RelayProfileID,
			AutoresponderEnabled: arCfg.Enabled || existing.AutoresponderEnabled,
			AutoresponderSubject: firstNonEmptyStr(existing.AutoresponderSubject, arCfg.Subject),
			AutoresponderBody:    firstNonEmptyStr(existing.AutoresponderBody, arCfg.Body),
			IsActive:             existing.IsActive && isActive,
			MaxSendsPerHour:      existing.MaxSendsPerHour,
		})
		if uErr != nil {
			return db.Mailbox{}, uErr
		}
		localMb = updated
		pwSecret = existing.PasswordHash
	} else {
		if !isActive {
			// Assign unusable random high-entropy bcrypt placeholder for locked/suspended accounts
			rndBytes := make([]byte, 24)
			_, _ = rand.Read(rndBytes)
			bHash, _ := bcrypt.GenerateFromPassword(rndBytes, 10)
			pwSecret = string(bHash)
		}
		created, cErr := e.Store.Q.CreateMailbox(ctx, db.CreateMailboxParams{
			DomainID:             dom.LocalDomainID.Bytes,
			LocalPart:            mb.LocalPart,
			Email:                mb.Email,
			PasswordHash:         pwSecret,
			QuotaBytes:           mb.QuotaBytes,
			OutboundMode:         mb.OutboundMode,
			RelayProfileID:       mb.RelayProfileID,
			AutoresponderEnabled: arCfg.Enabled,
			AutoresponderSubject: arCfg.Subject,
			AutoresponderBody:    arCfg.Body,
			IsActive:             isActive,
			MaxSendsPerHour:      100,
		})
		if cErr != nil {
			return db.Mailbox{}, cErr
		}
		localMb = created
	}

	if e.Stalwart != nil {
		if err := e.Stalwart.UpsertAccount(ctx, mb.Email, pwSecret, mb.QuotaBytes); err != nil {
			return db.Mailbox{}, fmt.Errorf("stalwart upsert %s: %w", mb.Email, err)
		}
	}

	// Import converted filters + mailbox/forwarder overlap rules idempotently by rule name
	existingRules, _ := e.Store.Q.ListMailRulesByMailbox(ctx, db.ListMailRulesByMailboxParams{
		MailboxID: pgtype.UUID{Bytes: localMb.ID, Valid: true},
		Column2:   "",
	})
	existingNames := make(map[string]bool, len(existingRules))
	for _, r := range existingRules {
		existingNames[r.Name] = true
	}

	importedRules := 0
	var parsedFilters []ConvertedFilter
	_ = json.Unmarshal(mb.FiltersJson, &parsedFilters)
	for idx, flt := range parsedFilters {
		if !flt.Supported {
			continue
		}
		rName := flt.Name
		if existingNames[rName] {
			importedRules++
			continue
		}
		condBytes, _ := json.Marshal(flt.Conditions)
		actBytes, _ := json.Marshal(flt.Actions)
		_, rErr := e.Store.Q.CreateMailRule(ctx, db.CreateMailRuleParams{
			MailboxID:      pgtype.UUID{Bytes: localMb.ID, Valid: true},
			Direction:      firstNonEmptyStr(flt.Direction, "inbound"),
			Name:           rName,
			Priority:       int32((idx + 1) * 10),
			MatchMode:      firstNonEmptyStr(flt.MatchMode, "all"),
			ConditionsJson: condBytes,
			ActionsJson:    actBytes,
			IsActive:       true,
		})
		if rErr == nil {
			existingNames[rName] = true
			importedRules++
		}
	}

	if len(overlapDests) > 0 {
		ruleName := "Migrated cPanel Forwarder"
		if !existingNames[ruleName] {
			conds, _ := json.Marshal([]rules.Condition{{Field: "recipient", Operator: "equals", Value: mb.Email}})
			acts := make([]rules.Action, 0, len(overlapDests))
			for _, dst := range dedupeStrings(overlapDests) {
				acts = append(acts, rules.Action{Type: "redirect", Value: dst})
			}
			actBytes, _ := json.Marshal(acts)
			_, _ = e.Store.Q.CreateMailRule(ctx, db.CreateMailRuleParams{
				MailboxID:      pgtype.UUID{Bytes: localMb.ID, Valid: true},
				Direction:      "inbound",
				Name:           ruleName,
				Priority:       5,
				MatchMode:      "all",
				ConditionsJson: conds,
				ActionsJson:    actBytes,
				IsActive:       true,
			})
		}
	}

	_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
		ID:              mb.ID,
		LocalMailboxID:  pgtype.UUID{Bytes: localMb.ID, Valid: true},
		Status:          "provisioning",
		CurrentStep:     "Account & rules provisioned",
		FiltersImported: int32(importedRules),
	})
	return localMb, nil
}

type mailboxProgressHook func(mbID uuid.UUID, synced, skipped, failed, bytesDone int64, wp WorkerProgress)

func (e *Engine) syncOneMailbox(ctx context.Context, sftpCli *sftp.Client, mb db.MigrationMailbox, isDelta bool) (int64, error) {
	return e.syncOneMailboxWithHooks(ctx, sftpCli, mb, isDelta, mb.RunID, nil)
}

func (e *Engine) syncOneMailboxWithHooks(ctx context.Context, sftpCli *sftp.Client, mb db.MigrationMailbox, isDelta bool, runID uuid.UUID, onLive mailboxProgressHook) (int64, error) {
	var bytesDone int64
	emitWorker := func(stage, folder string, fCur, fTot int32, mbSynced, mbSkip, mbFail int32, step string) {
		if onLive == nil {
			return
		}
		var pct int32
		if mb.SourceMsgCount > 0 {
			pct = int32(int64(mbSynced) * 100 / int64(mb.SourceMsgCount))
			if pct > 100 {
				pct = 100
			}
		} else if stage == "verifying_parity" {
			pct = 95
		}
		onLive(mb.ID, int64(mbSynced), int64(mbSkip), int64(mbFail), bytesDone, WorkerProgress{
			Email:         mb.Email,
			Domain:        mb.DomainName,
			Stage:         stage,
			Folder:        folder,
			FolderCurrent: fCur,
			FolderTotal:   fTot,
			MailboxSynced: mbSynced,
			MailboxTotal:  mb.SourceMsgCount,
			BytesDone:     bytesDone,
			Pct:           pct,
			Step:          step,
		})
	}

	markFail := func(step, msg string) {
		e.Telemetry.AddEvent(runID, "error", "mailbox", fmt.Sprintf("%s: %s (%s)", mb.Email, step, msg))
		_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
			ID:                 mb.ID,
			Status:             "failed",
			CurrentStep:        step,
			SyncedMsgCount:     mb.SyncedMsgCount,
			SkippedMsgCount:    mb.SkippedMsgCount,
			FailedMsgCount:     mb.FailedMsgCount,
			TargetMsgCount:     mb.TargetMsgCount,
			ContactsImported:   mb.ContactsImported,
			IdentitiesImported: mb.IdentitiesImported,
			FiltersImported:    mb.FiltersImported,
			FolderParityJson:   mb.FolderParityJson,
			LastError:          msg,
		})
	}

	if e.Stalwart == nil {
		err := fmt.Errorf("stalwart client not configured")
		markFail("Configuration error", err.Error())
		return 0, err
	}
	imapsAddr, adminUser, adminPass, ok := e.Stalwart.IMAPSConfig()
	if !ok {
		err := fmt.Errorf("STALWART_ADMIN_KEY must be user:pass format for IMAPS admin impersonation")
		markFail("Configuration error", err.Error())
		return 0, err
	}

	// Temporarily enable locked accounts during IMAP APPEND, then disable them again in defer
	if mb.IsLockedInCpanel {
		_ = e.Stalwart.SetAccountActive(ctx, mb.Email, true)
		defer func() {
			_ = e.Stalwart.SetAccountActive(context.Background(), mb.Email, false)
		}()
	} else {
		_ = e.Stalwart.SetAccountActive(ctx, mb.Email, true)
	}

	// Re-scan the remote Maildir on delta runs (or if empty) to find new messages
	var folders []MaildirFolder
	if isDelta {
		emitWorker("scanning_maildir", "", 0, 0, mb.SyncedMsgCount, 0, 0, "Scanning remote Maildir for new messages...")
		_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
			ID:             mb.ID,
			Status:         "syncing_mail",
			CurrentStep:    "Scanning remote Maildir delta...",
			SyncedMsgCount: mb.SyncedMsgCount,
		})
		refFolders, totMsgs, totBytes := ScanRemoteMaildirSFTP(sftpCli, mb.SourceMaildirPath)
		if len(refFolders) > 0 || mb.SourceMsgCount == 0 {
			folders = refFolders
			fj, _ := json.Marshal(folders)
			_ = e.Store.Q.UpdateMigrationMailboxDiscoveryRefresh(ctx, db.UpdateMigrationMailboxDiscoveryRefreshParams{
				ID:                mb.ID,
				SourceFoldersJson: fj,
				SourceMsgCount:    int32(totMsgs),
				SourceSizeBytes:   totBytes,
			})
			mb.SourceMsgCount = int32(totMsgs)
			mb.SourceSizeBytes = totBytes
		}
	}
	if len(folders) == 0 {
		_ = json.Unmarshal(mb.SourceFoldersJson, &folders)
	}

	// Load existing synced keys into memory for O(1) delta skip
	syncedRows, _ := e.Store.Q.ListSyncedMessageKeys(ctx, mb.ID)
	syncedSet := make(map[string]bool, len(syncedRows))
	for _, sr := range syncedRows {
		syncedSet[sr.FolderKey+"|"+sr.SourceBaseKey] = true
	}

	// Query Stalwart folders via Admin JMAP to match special-use folder names ("Sent Items", "Deleted Items", "Junk Mail")
	emitWorker("connecting_imap", "", 0, 0, int32(len(syncedRows)), 0, 0, "Connecting Stalwart IMAPS...")
	_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
		ID:             mb.ID,
		Status:         "syncing_mail",
		CurrentStep:    "Connecting Stalwart IMAPS...",
		SyncedMsgCount: int32(len(syncedRows)),
	})
	targetByRole := map[string]string{}
	if swFolders, err := e.Stalwart.ListAccountMailboxes(ctx, mb.Email); err == nil {
		for _, sf := range swFolders {
			if sf.Role != "" {
				targetByRole[strings.ToLower(sf.Role)] = sf.Name
			}
		}
	}

	// Dial Stalwart IMAPS and impersonate target mailbox using Stalwart "<user>%<admin>" composite login.
	imapsHost, _, _ := net.SplitHostPort(imapsAddr)
	isLocalIMAPS := imapsHost == "127.0.0.1" || imapsHost == "localhost" || imapsHost == "::1"
	imapCli, err := imapclient.DialTLS(imapsAddr, &imapclient.Options{
		TLSConfig: &tls.Config{InsecureSkipVerify: isLocalIMAPS, MinVersion: tls.VersionTLS12},
		Dialer:    &net.Dialer{Timeout: 15 * time.Second},
	})
	if err != nil {
		markFail("IMAPS connect failed", err.Error())
		return 0, err
	}
	defer imapCli.Close()

	if err := imapCli.Authenticate(sasl.NewPlainClient("", mb.Email+"%"+adminUser, adminPass)); err != nil {
		markFail("IMAPS impersonation failed", err.Error())
		return 0, err
	}

	var (
		syncedCount    int32
		skippedCount   int32
		failedCount    int32
		totalReadDur   time.Duration
		totalAppendDur time.Duration
		lastMsgErr     string
		batchFolders   []string
		batchKeys      []string
		batchHashes    []string
		lastProgress   = time.Now()
		lastLiveTick   = time.Now()
	)
	flushBatch := func() {
		if len(batchKeys) == 0 {
			return
		}
		_ = e.Store.Q.UpsertSyncedMessagesBatch(ctx, db.UpsertSyncedMessagesBatchParams{
			MigrationMailboxID: mb.ID,
			Column2:            batchFolders,
			Column3:            batchKeys,
			Column4:            batchHashes,
		})
		batchFolders = batchFolders[:0]
		batchKeys = batchKeys[:0]
		batchHashes = batchHashes[:0]
	}

	e.Telemetry.AddEvent(runID, "info", "mailbox", fmt.Sprintf("Worker started %s (%d msgs across %d folder(s))", mb.Email, mb.SourceMsgCount, len(folders)))
	emitWorker("streaming_mail", "", 0, 0, int32(len(syncedRows)), 0, 0, "Streaming emails to Stalwart")
	_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
		ID:             mb.ID,
		Status:         "syncing_mail",
		CurrentStep:    "Streaming emails to Stalwart",
		SyncedMsgCount: int32(len(syncedRows)),
	})

	for _, f := range folders {
		if ctx.Err() != nil {
			flushBatch()
			return int64(syncedCount), ctx.Err()
		}
		targetFolder := resolveStalwartTargetFolder(f, targetByRole)
		if !strings.EqualFold(targetFolder, "Inbox") {
			// Create folder if it does not exist (ignore ALREADYEXISTS errors)
			_ = imapCli.Create(targetFolder, nil).Wait()
		}

		var folderNew, folderSkip, folderCur int32
		folderStep := fmt.Sprintf("Streaming %s (0/%d)", targetFolder, f.MsgCount)
		emitWorker("streaming_mail", targetFolder, 0, int32(f.MsgCount), int32(len(syncedRows))+syncedCount, skippedCount, failedCount, folderStep)

		basePath := mb.SourceMaildirPath
		if f.MaildirRel != "" {
			basePath = JoinClean(mb.SourceMaildirPath, f.MaildirRel)
		}

		for _, sub := range MaildirSubdirs {
			subPath := JoinClean(basePath, sub)
			entries, rErr := sftpCli.ReadDir(subPath)
			if rErr != nil {
				continue
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			var prefetchJobs, largeJobs []maildirReadJob
			for _, fe := range entries {
				if fe.IsDir() || ctx.Err() != nil {
					continue
				}
				baseKey, flags, ok := ParseMaildirFilename(fe.Name())
				if !ok {
					continue
				}
				dedupKey := f.MaildirRel + "|" + baseKey
				if syncedSet[dedupKey] {
					skippedCount++
					folderSkip++
					folderCur++
					if time.Since(lastLiveTick) >= 350*time.Millisecond {
						lastLiveTick = time.Now()
						stepStr := fmt.Sprintf("Checking %s (%d/%d)", targetFolder, folderCur, f.MsgCount)
						emitWorker("streaming_mail", targetFolder, folderCur, int32(f.MsgCount), int32(len(syncedRows))+syncedCount, skippedCount, failedCount, stepStr)
					}
					continue
				}
				job := maildirReadJob{
					name:     fe.Name(),
					baseKey:  baseKey,
					flags:    flags,
					fullFile: JoinClean(subPath, fe.Name()),
					modTime:  fe.ModTime(),
					dedupKey: dedupKey,
				}
				if fe.Size() > maildirLargeFileBytes {
					largeJobs = append(largeJobs, job)
				} else {
					prefetchJobs = append(prefetchJobs, job)
				}
			}

			handlePrefetched := func(res prefetchedMaildirMsg) {
				if ctx.Err() != nil {
					return
				}
				if res.err != nil {
					failedCount++
					folderCur++
					lastMsgErr = fmt.Sprintf("%s: %v", res.job.name, res.err)
					return
				}
				totalReadDur += res.readDur

				appendStart := time.Now()
				var appendErr error
				for attempt := 0; attempt < 3; attempt++ {
					appendErr = appendIMAPMessage(imapCli, targetFolder, res.job.flags, res.internalDate, res.normBytes)
					if appendErr == nil {
						break
					}
					time.Sleep(time.Duration(attempt+1) * 300 * time.Millisecond)
				}
				totalAppendDur += time.Since(appendStart)
				if appendErr != nil {
					failedCount++
					folderCur++
					lastMsgErr = fmt.Sprintf("%s -> %s: %v", res.job.name, targetFolder, appendErr)
					return
				}

				syncedSet[res.job.dedupKey] = true
				syncedCount++
				folderNew++
				folderCur++
				bytesDone += int64(len(res.normBytes))
				sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(res.msgID))))
				batchFolders = append(batchFolders, f.MaildirRel)
				batchKeys = append(batchKeys, res.job.baseKey)
				batchHashes = append(batchHashes, hex.EncodeToString(sum[:16]))

				if len(batchKeys) >= 50 {
					flushBatch()
				}
				if time.Since(lastLiveTick) >= 350*time.Millisecond || folderNew == 1 {
					lastLiveTick = time.Now()
					stepStr := fmt.Sprintf("Streaming %s (%d/%d)", targetFolder, folderCur, f.MsgCount)
					emitWorker("streaming_mail", targetFolder, folderCur, int32(f.MsgCount), int32(len(syncedRows))+syncedCount, skippedCount, failedCount, stepStr)
				}
				if time.Since(lastProgress) > 1200*time.Millisecond {
					lastProgress = time.Now()
					_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
						ID:              mb.ID,
						Status:          "syncing_mail",
						CurrentStep:     fmt.Sprintf("Streaming %s (%d/%d)", targetFolder, int32(len(syncedRows))+syncedCount, mb.SourceMsgCount),
						SyncedMsgCount:  int32(len(syncedRows)) + syncedCount,
						SkippedMsgCount: skippedCount,
						FailedMsgCount:  failedCount,
					})
				}
			}

			readMsg := func(j maildirReadJob) ([]byte, string, time.Time, error) {
				return readAndPrepareMessage(sftpCli, j.fullFile)
			}

			if len(prefetchJobs) > 0 && ctx.Err() == nil {
				resCh, stop := streamPrefetchedMessages(ctx, prefetchJobs, maildirPrefetchWorkers, readMsg)
				for res := range resCh {
					handlePrefetched(res)
					if ctx.Err() != nil {
						break
					}
				}
				stop()
			}

			for _, j := range largeJobs {
				if ctx.Err() != nil {
					break
				}
				handlePrefetched(fetchOneMaildirJob(j, readMsg))
			}
		}
		if folderNew > 0 || (f.MsgCount > 0 && folderSkip > 0) {
			e.Telemetry.AddEvent(runID, "ok", "maildir", fmt.Sprintf("%s · %s finished (%d synced, %d skipped)", mb.Email, targetFolder, folderNew, folderSkip))
		}
	}
	flushBatch()

	// Sync JMAP Contacts + Identities directly into Stalwart
	contactsImported := int32(0)
	identitiesImported := int32(0)
	if e.Stalwart != nil {
		var rcIdents []RoundcubeIdentity
		var rcContacts []RoundcubeContact
		_ = json.Unmarshal(mb.IdentitiesJson, &rcIdents)
		_ = json.Unmarshal(mb.ContactsJson, &rcContacts)
		if isDelta || (len(rcIdents) == 0 && len(rcContacts) == 0) {
			etcDomDir := etcDomDirFromMailbox(mb)
			if rIdents, rContacts, hasFile, rErr := readRemoteRoundcubeSQLite(ctx, sftpCli, etcDomDir, mb.LocalPart, mb.Email); rErr != nil {
				if lastMsgErr == "" {
					lastMsgErr = "Roundcube SQLite read error: " + rErr.Error()
				}
			} else if hasFile {
				if len(rIdents) > 0 || len(rcIdents) == 0 {
					rcIdents = rIdents
				}
				if len(rContacts) > 0 || len(rcContacts) == 0 {
					rcContacts = rContacts
				}
				idJ, _ := json.Marshal(rcIdents)
				ctJ, _ := json.Marshal(rcContacts)
				_ = e.Store.Q.UpdateMigrationMailboxRoundcube(ctx, db.UpdateMigrationMailboxRoundcubeParams{
					ID:             mb.ID,
					IdentitiesJson: idJ,
					ContactsJson:   ctJ,
				})
				mb.IdentitiesJson = idJ
				mb.ContactsJson = ctJ
			}
		}
		if len(rcIdents) > 0 || len(rcContacts) > 0 {
			emitWorker("syncing_profile", "", 0, 0, int32(len(syncedRows))+syncedCount, skippedCount, failedCount, "Syncing JMAP contacts & HTML signatures...")
			_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
				ID:              mb.ID,
				Status:          "syncing_profile",
				CurrentStep:     "Syncing JMAP contacts & signatures",
				SyncedMsgCount:  int32(len(syncedRows)) + syncedCount,
				SkippedMsgCount: skippedCount,
				FailedMsgCount:  failedCount,
			})
			jmapIdents, jmapContacts := buildJMAPProfileInputs(rcIdents, rcContacts)
			if idW, ctW, sErr := e.Stalwart.SyncAccountProfile(ctx, mb.Email, jmapIdents, jmapContacts); sErr != nil {
				if lastMsgErr == "" {
					lastMsgErr = "JMAP profile sync warning: " + sErr.Error()
				}
				e.Telemetry.AddEvent(runID, "warn", "roundcube", fmt.Sprintf("%s · JMAP profile sync warning: %v", mb.Email, sErr))
			} else {
				contactsImported = int32(ctW)
				identitiesImported = int32(idW)
				e.Telemetry.AddEvent(runID, "ok", "roundcube", fmt.Sprintf("%s · imported %d contacts & %d identities", mb.Email, ctW, idW))
			}
		}
	}

	// Verify folder-by-folder message counts in Stalwart
	emitWorker("verifying_parity", "", 0, 0, int32(len(syncedRows))+syncedCount, skippedCount, failedCount, "Verifying JMAP folder parity...")
	_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
		ID:              mb.ID,
		Status:          "verifying",
		CurrentStep:     "Verifying folder count parity",
		SyncedMsgCount:  int32(len(syncedRows)) + syncedCount,
		SkippedMsgCount: skippedCount,
		FailedMsgCount:  failedCount,
	})
	swFolders, _ := e.Stalwart.ListAccountMailboxes(ctx, mb.Email)
	parity, targetTotal := ComputeFolderParity(folders, swFolders)
	parityJSON, _ := json.Marshal(parity)

	finalMbStatus := "completed"
	finalMbStep := fmt.Sprintf("Verified %d/%d messages synced", targetTotal, mb.SourceMsgCount)
	if isDelta {
		if syncedCount > 0 {
			finalMbStep = fmt.Sprintf("+%d new · %d skipped · %d/%d verified", syncedCount, skippedCount, targetTotal, mb.SourceMsgCount)
		} else {
			finalMbStep = fmt.Sprintf("Up to date · %d skipped · %d/%d verified", skippedCount, targetTotal, mb.SourceMsgCount)
		}
	}
	if failedCount > 0 {
		finalMbStatus = "failed"
		finalMbStep = fmt.Sprintf("%d message(s) failed to append", failedCount)
	} else if mb.SourceMsgCount > 0 && targetTotal < int(mb.SourceMsgCount) {
		finalMbStatus = "failed"
		finalMbStep = fmt.Sprintf("Target count mismatch (%d in Stalwart vs %d expected)", targetTotal, mb.SourceMsgCount)
		if lastMsgErr == "" {
			lastMsgErr = finalMbStep
		}
	}
	if finalMbStatus == "completed" {
		timingNote := ""
		if syncedCount > 0 {
			avgReadMs := (totalReadDur / time.Duration(syncedCount)).Milliseconds()
			avgAppendMs := (totalAppendDur / time.Duration(syncedCount)).Milliseconds()
			timingNote = fmt.Sprintf(" (avg fetch %dms, save %dms)", avgReadMs, avgAppendMs)
		}
		e.Telemetry.AddEvent(runID, "ok", "parity", fmt.Sprintf("Completed %s — %s%s", mb.Email, finalMbStep, timingNote))
	} else {
		e.Telemetry.AddEvent(runID, "error", "parity", fmt.Sprintf("Failed %s — %s", mb.Email, finalMbStep))
	}
	now := time.Now()
	_ = e.Store.Q.UpdateMigrationMailboxProgress(ctx, db.UpdateMigrationMailboxProgressParams{
		ID:                 mb.ID,
		Status:             finalMbStatus,
		CurrentStep:        finalMbStep,
		SyncedMsgCount:     int32(len(syncedRows)) + syncedCount,
		SkippedMsgCount:    skippedCount,
		FailedMsgCount:     failedCount,
		TargetMsgCount:     int32(targetTotal),
		ContactsImported:   contactsImported,
		IdentitiesImported: identitiesImported,
		FiltersImported:    mb.FiltersImported,
		FolderParityJson:   parityJSON,
		LastError:          lastMsgErr,
		LastSyncedAt:       pgtype.Timestamptz{Time: now, Valid: true},
	})
	if finalMbStatus != "completed" {
		return int64(syncedCount), fmt.Errorf("%s", lastMsgErr)
	}
	return int64(syncedCount), nil
}

// ComputeFolderParity aligns each source Maildir folder with its Stalwart target folder and checks exact count parity.
func ComputeFolderParity(source []MaildirFolder, target []stalwart.AccountMailboxSummary) ([]FolderParity, int) {
	byRole := make(map[string]stalwart.AccountMailboxSummary)
	byName := make(map[string]stalwart.AccountMailboxSummary)
	totalTarget := 0
	for _, tf := range target {
		totalTarget += tf.TotalEmails
		if tf.Role != "" {
			byRole[strings.ToLower(tf.Role)] = tf
		}
		byName[strings.ToLower(tf.Name)] = tf
	}

	out := make([]FolderParity, 0, len(source))
	for _, sf := range source {
		var matchedFolder stalwart.AccountMailboxSummary
		var found bool
		if sf.Role != "" && sf.Role != "custom" && sf.Role != "archive" {
			matchedFolder, found = byRole[strings.ToLower(sf.Role)]
		}
		if !found {
			matchedFolder, found = byName[strings.ToLower(sf.IMAPName)]
		}
		targetName := sf.IMAPName
		targetCount := 0
		if found {
			targetName = matchedFolder.Name
			targetCount = matchedFolder.TotalEmails
		}
		srcLabel := sf.MaildirRel
		if srcLabel == "" {
			srcLabel = "INBOX"
		}
		out = append(out, FolderParity{
			SourceFolder: srcLabel,
			TargetFolder: targetName,
			Role:         sf.Role,
			SourceCount:  sf.MsgCount,
			TargetCount:  targetCount,
			Matched:      targetCount >= sf.MsgCount,
		})
	}
	return out, totalTarget
}

// RefreshFolderParity updates an already-migrated mailbox's per-folder source counts after Re-Inspect
// so Folders parity and Matched flags never stay stuck at stale green counts when new source mail arrives.
func RefreshFolderParity(existing []FolderParity, source []MaildirFolder) []FolderParity {
	byRole := make(map[string]FolderParity, len(existing))
	bySource := make(map[string]FolderParity, len(existing))
	byTarget := make(map[string]FolderParity, len(existing))
	for _, ep := range existing {
		if ep.Role != "" && ep.Role != "custom" && ep.Role != "archive" {
			byRole[strings.ToLower(ep.Role)] = ep
		}
		if ep.SourceFolder != "" {
			bySource[strings.ToLower(ep.SourceFolder)] = ep
		}
		if ep.TargetFolder != "" {
			byTarget[strings.ToLower(ep.TargetFolder)] = ep
		}
	}

	out := make([]FolderParity, 0, len(source))
	for _, sf := range source {
		srcLabel := sf.MaildirRel
		if srcLabel == "" {
			srcLabel = "INBOX"
		}
		var prev FolderParity
		var found bool
		if sf.Role != "" && sf.Role != "custom" && sf.Role != "archive" {
			prev, found = byRole[strings.ToLower(sf.Role)]
		}
		if !found {
			prev, found = bySource[strings.ToLower(srcLabel)]
		}
		if !found {
			prev, found = byTarget[strings.ToLower(sf.IMAPName)]
		}
		targetName := sf.IMAPName
		targetCount := 0
		if found {
			if prev.TargetFolder != "" {
				targetName = prev.TargetFolder
			}
			targetCount = prev.TargetCount
		}
		out = append(out, FolderParity{
			SourceFolder: srcLabel,
			TargetFolder: targetName,
			Role:         sf.Role,
			SourceCount:  sf.MsgCount,
			TargetCount:  targetCount,
			Matched:      targetCount >= sf.MsgCount,
		})
	}
	return out
}

func resolveStalwartTargetFolder(f MaildirFolder, targetByRole map[string]string) string {
	if f.Role != "" && f.Role != "custom" && f.Role != "archive" {
		if name, ok := targetByRole[strings.ToLower(f.Role)]; ok && name != "" {
			return name
		}
	}
	return f.IMAPName
}

const (
	maildirPrefetchWorkers = 6
	maildirLargeFileBytes  = 4 * 1024 * 1024
)

type maildirReadJob struct {
	name     string
	baseKey  string
	flags    []imap.Flag
	fullFile string
	modTime  time.Time
	dedupKey string
}

type prefetchedMaildirMsg struct {
	job          maildirReadJob
	normBytes    []byte
	msgID        string
	internalDate time.Time
	readDur      time.Duration
	err          error
}

func fetchOneMaildirJob(j maildirReadJob, readFn func(maildirReadJob) ([]byte, string, time.Time, error)) prefetchedMaildirMsg {
	start := time.Now()
	normBytes, msgID, hdrDate, err := readFn(j)
	readDur := time.Since(start)
	if err != nil {
		return prefetchedMaildirMsg{job: j, readDur: readDur, err: err}
	}
	internalDate := hdrDate
	if internalDate.IsZero() {
		internalDate = j.modTime
	}
	if internalDate.IsZero() {
		internalDate = time.Now()
	}
	return prefetchedMaildirMsg{
		job:          j,
		normBytes:    normBytes,
		msgID:        msgID,
		internalDate: internalDate,
		readDur:      readDur,
	}
}

func streamPrefetchedMessages(
	ctx context.Context,
	jobs []maildirReadJob,
	workers int,
	readFn func(maildirReadJob) ([]byte, string, time.Time, error),
) (<-chan prefetchedMaildirMsg, func()) {
	if workers < 1 {
		workers = 1
	}
	if len(jobs) < workers {
		workers = len(jobs)
	}
	pCtx, cancel := context.WithCancel(ctx)
	jobCh := make(chan maildirReadJob)
	resCh := make(chan prefetchedMaildirMsg)
	closedCh := make(chan struct{})

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobCh {
				if pCtx.Err() != nil {
					return
				}
				res := fetchOneMaildirJob(j, readFn)
				select {
				case resCh <- res:
				case <-pCtx.Done():
					return
				}
			}
		}()
	}

	go func() {
		defer close(jobCh)
		for _, j := range jobs {
			select {
			case jobCh <- j:
			case <-pCtx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(resCh)
		close(closedCh)
	}()

	stop := func() {
		cancel()
		<-closedCh
	}
	return resCh, stop
}

func readAndPrepareMessage(sftpCli *sftp.Client, remoteFile string) ([]byte, string, time.Time, error) {
	f, err := sftpCli.Open(remoteFile)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64*1024*1024))
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return DecodeAndNormalizeMIME(raw)
}

func appendIMAPMessage(cli *imapclient.Client, folder string, flags []imap.Flag, internalDate time.Time, body []byte) error {
	opts := &imap.AppendOptions{
		Flags: flags,
		Time:  internalDate,
	}
	cmd := cli.Append(folder, int64(len(body)), opts)
	if _, err := cmd.Write(body); err != nil {
		_ = cmd.Close()
		return err
	}
	if err := cmd.Close(); err != nil {
		return err
	}
	_, err := cmd.Wait()
	return err
}

// DecryptRunConn decrypts the source SSH connection configuration stored on a migration run.
func (e *Engine) DecryptRunConn(run db.MigrationRun) (SourceConnConfig, error) {
	sec, err := e.Box.Decrypt(run.SshSecretEnc)
	if err != nil {
		return SourceConnConfig{}, fmt.Errorf("decrypt source SSH secret: %w", err)
	}
	var pass string
	if len(run.SshPassphraseEnc) > 0 {
		if pb, pErr := e.Box.Decrypt(run.SshPassphraseEnc); pErr == nil {
			pass = string(pb)
		}
	}
	return SourceConnConfig{
		Host:          run.SourceHost,
		Port:          int(run.SourcePort),
		User:          run.SourceUser,
		AuthType:      run.AuthType,
		Secret:        string(sec),
		Passphrase:    pass,
		RoundcubeMode: run.RoundcubeMode,
	}, nil
}

func (e *Engine) failRun(ctx context.Context, runID uuid.UUID, errMsg string) {
	now := time.Now()
	_ = e.Store.Q.UpdateMigrationRunStatus(ctx, db.UpdateMigrationRunStatusParams{
		ID:          runID,
		Status:      "failed",
		CurrentStep: "Failed",
		ErrorText:   errMsg,
		FinishedAt:  pgtype.Timestamptz{Time: now, Valid: true},
	})
	e.Telemetry.AddEvent(runID, "error", "migration", errMsg)
	e.Telemetry.FinishRun(runID, "failed", "Migration Failed", errMsg)
	e.emit(runID, "migration.failed", map[string]any{"error": errMsg})
}

func (e *Engine) emit(runID uuid.UUID, ev string, payload map[string]any) {
	if e.Broadcast == nil {
		return
	}
	payload["run_id"] = runID.String()
	e.Broadcast(ev, payload)
}

// VerifyDomainDNS checks live public DNS records (MX, SPF, DKIM, DMARC, TLS-RPT, and MTA-STS).
func VerifyDomainDNS(ctx context.Context, domain, dkimSelector, expectedDKIMPub, expectedHost, expectedIP string, requireBrevo bool) DNSStatusReport {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	expectedHost = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(expectedHost)), ".")
	expectedIP = strings.TrimSpace(expectedIP)
	rep := DNSStatusReport{
		Domain:       domain,
		CheckedAt:    time.Now().UTC(),
		ExpectedHost: expectedHost,
		ExpectedIP:   expectedIP,
	}

	fn := cloudflare.PublicDNSLookupFuncs()
	if mxs, err := fn.LookupMX(ctx, domain); err == nil {
		for _, mx := range mxs {
			h := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
			rep.ActualMX = append(rep.ActualMX, h)
			if expectedHost != "" && h == expectedHost {
				rep.MXMatches = true
			}
		}
	}

	var expectedIPs []string
	if expectedIP != "" {
		expectedIPs = append(expectedIPs, expectedIP)
	}

	if txts, err := fn.LookupTXT(ctx, domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
				rep.SPFRecord = t
				spfRes := cloudflare.InspectSPF(ctx, fn, domain, t, expectedHost, expectedIPs, requireBrevo)
				rep.HasSPF = spfRes.Valid
				rep.SPFValid = spfRes.Valid
				rep.SPFIssues = append(rep.SPFIssues, spfRes.Errors...)
				rep.SPFIssues = append(rep.SPFIssues, spfRes.Warnings...)
				break
			}
		}
	}
	if rep.SPFRecord == "" {
		rep.SPFIssues = append(rep.SPFIssues, "No SPF (v=spf1) TXT record published yet")
	}

	if dkimSelector != "" {
		if txts, err := fn.LookupTXT(ctx, dkimSelector+"._domainkey."+domain); err == nil && len(txts) > 0 {
			joined := strings.Join(txts, "")
			rep.DKIMRecord = joined
			dkRes := cloudflare.InspectDKIM(joined, expectedDKIMPub)
			rep.HasDKIM = dkRes.Valid
			rep.DKIMValid = dkRes.Valid
			rep.DKIMIssues = append(rep.DKIMIssues, dkRes.Errors...)
			rep.DKIMIssues = append(rep.DKIMIssues, dkRes.Warnings...)
		} else {
			rep.DKIMIssues = append(rep.DKIMIssues, "No TXT record at "+dkimSelector+"._domainkey."+domain)
		}
	}

	if txts, err := fn.LookupTXT(ctx, "_dmarc."+domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
				rep.DMARCRecord = t
				dmRes := cloudflare.InspectDMARC(t)
				rep.HasDMARC = dmRes.Valid
				rep.DMARCValid = dmRes.Valid
				rep.DMARCPolicy = dmRes.Policy
				rep.DMARCWarnings = append(rep.DMARCWarnings, dmRes.Errors...)
				rep.DMARCWarnings = append(rep.DMARCWarnings, dmRes.Warnings...)
				break
			}
		}
	}
	if rep.DMARCRecord == "" {
		rep.DMARCWarnings = append(rep.DMARCWarnings, "No _dmarc."+domain+" TXT record published yet")
	}

	if txts, err := fn.LookupTXT(ctx, "_smtp._tls."+domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=tlsrptv1") {
				rep.HasTLSRPT = true
				rep.TLSRPTRecord = t
				break
			}
		}
	}
	if txts, err := fn.LookupTXT(ctx, "_mta-sts."+domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=stsv1") {
				rep.HasMTASTS = true
				rep.MTASTSRecord = t
				break
			}
		}
	}
	return rep
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func etcDomDirFromMailbox(mb db.MigrationMailbox) string {
	homeDir := "/home/" + mb.CpanelUser
	if idx := strings.Index(mb.SourceMaildirPath, "/mail/"); idx > 0 {
		homeDir = mb.SourceMaildirPath[:idx]
	}
	return JoinClean(homeDir, "etc", mb.DomainName)
}

// buildJMAPProfileInputs converts stored Roundcube identities and contacts into Stalwart JMAP sync payloads.
func buildJMAPProfileInputs(rcIdents []RoundcubeIdentity, rcContacts []RoundcubeContact) ([]stalwart.IdentitySyncInput, []stalwart.ContactSyncInput) {
	var jmapIdents []stalwart.IdentitySyncInput
	for _, idn := range rcIdents {
		jmapIdents = append(jmapIdents, stalwart.IdentitySyncInput{
			Name:          idn.Name,
			Email:         idn.Email,
			ReplyTo:       idn.ReplyTo,
			Bcc:           idn.Bcc,
			Signature:     idn.Signature,
			HTMLSignature: idn.HTMLSignature,
		})
	}
	var jmapContacts []stalwart.ContactSyncInput
	for _, c := range rcContacts {
		ci := stalwart.ContactSyncInput{
			UID:          c.UID,
			FullName:     c.FullName,
			FirstName:    c.FirstName,
			LastName:     c.LastName,
			MiddleName:   c.MiddleName,
			Nickname:     c.Nickname,
			Organization: c.Organization,
			Title:        c.Title,
			Websites:     c.Websites,
			Notes:        c.Notes,
		}
		for _, em := range c.Emails {
			ci.Emails = append(ci.Emails, stalwart.ContactTypedVal{Type: em.Type, Value: em.Value})
		}
		for _, ph := range c.Phones {
			ci.Phones = append(ci.Phones, stalwart.ContactTypedVal{Type: ph.Type, Value: ph.Value})
		}
		jmapContacts = append(jmapContacts, ci)
	}
	return jmapIdents, jmapContacts
}
