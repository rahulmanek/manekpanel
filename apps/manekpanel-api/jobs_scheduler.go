package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/backup"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/version"
)

func (s *server) startWorkerAndScheduler(ctx context.Context) {
	s.appCtx = ctx
	if s.store == nil {
		return
	}
	_ = s.store.Q.RecoverStuckBackgroundJobs(ctx)
	_ = s.store.Q.RecoverStuckMigrationRuns(ctx)
	_ = s.store.Q.FailStaleRunningBackupRuns(ctx)
	s.startAnalyticsWorkers(ctx)

	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			s.drainBackgroundJobs(ctx)
			select {
			case <-ctx.Done():
				return
			case <-s.jobKick:
			case <-ticker.C:
			}
		}
	}()

	go func() {
		s.syncTelemetryAndOutboundIP(ctx)
	}()

	go func() {
		maintTicker := time.NewTicker(6 * time.Hour)
		defer maintTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-maintTicker.C:
				s.runScheduledMaintenance(ctx)
			}
		}
	}()

	go func() {
		cronTicker := time.NewTicker(1 * time.Minute)
		defer cronTicker.Stop()
		var lastMinute int64
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-cronTicker.C:
				minuteKey := now.UTC().Unix() / 60
				if minuteKey != lastMinute {
					lastMinute = minuteKey
					s.runDueScheduledBackups(ctx, now)
				}
			}
		}
	}()
}

func (s *server) runDueScheduledBackups(ctx context.Context, now time.Time) {
	if s.store == nil || s.agent == nil {
		return
	}
	bCtx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	targets, err := s.store.Q.ListBackupTargets(bCtx)
	if err != nil {
		return
	}
	isWeeklyVerify := now.UTC().Weekday() == time.Sunday && now.UTC().Hour() == 3 && now.UTC().Minute() == 30
	host := s.effectiveHostname(bCtx)
	brand := s.effectiveBrandName(bCtx)
	ver := version.Current().Version

	for _, target := range targets {
		if cronMatchesTime(target.ScheduleCron, now) {
			repoPW, envMap, err := s.decryptBackupTargetCreds(target)
			if err != nil {
				continue
			}
			tid := target.ID
			runRow, rErr := s.store.Q.CreateBackupRun(bCtx, db.CreateBackupRunParams{
				TargetID: db.ToPgUUID(&tid),
				RunType:  "backup",
			})
			if rErr != nil {
				continue
			}
			res, runErr := s.agent.RunBackup(bCtx, rpc.BackupRunParams{
				Repository:    target.Repository,
				RepoPassword:  repoPW,
				Env:           envMap,
				RetentionDays: target.RetentionDays,
				ExcludeGlobs:  target.ExcludeGlobs,
				PanelHostname: host,
				PanelBrand:    brand,
				PanelVersion:  ver,
			})
			status := "completed"
			var snapID, logOut string
			var size int64
			var manBytes []byte
			if runErr != nil {
				status = "failed"
				logOut = runErr.Error()
			} else if res != nil {
				snapID = res.SnapshotID
				size = res.SizeBytes
				logOut = res.Output
				if res.Manifest != nil {
					manBytes, _ = json.Marshal(res.Manifest)
				}
			}
			_, _ = s.store.Q.FinishBackupRun(bCtx, db.FinishBackupRunParams{
				ID:           runRow.ID,
				Status:       status,
				SnapshotID:   snapID,
				SizeBytes:    size,
				LogOutput:    logOut,
				ManifestJson: manBytes,
			})
		}

		if isWeeklyVerify && target.VerifyDataPct > 0 {
			repoPW, envMap, err := s.decryptBackupTargetCreds(target)
			if err != nil {
				continue
			}
			tid := target.ID
			runRow, rErr := s.store.Q.CreateBackupRun(bCtx, db.CreateBackupRunParams{
				TargetID: db.ToPgUUID(&tid),
				RunType:  "verify",
			})
			if rErr != nil {
				continue
			}
			vRes, vErr := s.agent.VerifyBackup(bCtx, rpc.BackupVerifyParams{
				Repository:   target.Repository,
				RepoPassword: repoPW,
				Env:          envMap,
				ReadDataPct:  target.VerifyDataPct,
			})
			status := "completed"
			logOut := ""
			var verAt pgtype.Timestamptz
			if vErr != nil {
				status = "failed"
				logOut = vErr.Error()
			} else if vRes != nil {
				logOut = vRes.Output
				if vRes.OK {
					verAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
				}
			}
			var emptyMan []byte
			_ = backup.DefaultExcludeGlobs
			_, _ = s.store.Q.FinishBackupRun(bCtx, db.FinishBackupRunParams{
				ID:           runRow.ID,
				Status:       status,
				SnapshotID:   "check",
				SizeBytes:    0,
				LogOutput:    logOut,
				ManifestJson: emptyMan,
				VerifiedAt:   verAt,
			})
		}
	}
}

func cronMatchesTime(expr string, t time.Time) bool {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return false
	}
	return matchCronField(fields[0], t.Minute(), 0, 59) &&
		matchCronField(fields[1], t.Hour(), 0, 23) &&
		matchCronField(fields[2], t.Day(), 1, 31) &&
		matchCronField(fields[3], int(t.Month()), 1, 12) &&
		matchCronField(fields[4], int(t.Weekday()), 0, 7)
}

func matchCronField(field string, val, minV, maxV int) bool {
	if field == "*" {
		return true
	}
	for _, part := range strings.Split(field, ",") {
		step := 1
		if sIdx := strings.IndexByte(part, '/'); sIdx >= 0 {
			st, err := strconv.Atoi(part[sIdx+1:])
			if err != nil || st <= 0 {
				return false
			}
			step = st
			part = part[:sIdx]
		}
		if part == "*" {
			if (val-minV)%step == 0 {
				return true
			}
			continue
		}
		if rIdx := strings.IndexByte(part, '-'); rIdx >= 0 {
			lo, e1 := strconv.Atoi(part[:rIdx])
			hi, e2 := strconv.Atoi(part[rIdx+1:])
			if e1 != nil || e2 != nil || lo < minV || hi > maxV {
				continue
			}
			if val >= lo && val <= hi && (val-lo)%step == 0 {
				return true
			}
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			continue
		}
		if maxV == 7 && n == 7 {
			n = 0
		}
		if val == n {
			return true
		}
	}
	return false
}

func (s *server) kickWorker() {
	if s.jobKick == nil {
		return
	}
	select {
	case s.jobKick <- struct{}{}:
	default:
	}
}

func (s *server) drainBackgroundJobs(ctx context.Context) {
	for ctx.Err() == nil {
		job, err := s.store.Q.ClaimNextBackgroundJob(ctx)
		if err != nil {
			return
		}
		if err := s.runJob(ctx, job); err != nil {
			log.Printf("job %s (%s) failed: %v", job.ID, job.JobType, err)
			_ = s.store.Q.FailBackgroundJob(ctx, db.FailBackgroundJobParams{
				ID:          job.ID,
				CurrentStep: "Failed",
				ErrorText:   err.Error(),
			})
			s.broadcastEvent("job.failed", map[string]any{"job_id": job.ID.String(), "error": err.Error()})
		} else {
			_ = s.store.Q.CompleteBackgroundJob(ctx, db.CompleteBackgroundJobParams{
				ID:          job.ID,
				CurrentStep: "Completed",
			})
			s.broadcastEvent("job.completed", map[string]any{"job_id": job.ID.String()})
		}
	}
}

func (s *server) runJob(ctx context.Context, job db.BackgroundJob) error {
	jobCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	switch job.JobType {
	case "domain.purge":
		domID, err := uuid.Parse(job.TargetID)
		if err != nil {
			return fmt.Errorf("invalid domain target id %q", job.TargetID)
		}
		var opts DomainPurgeOptions
		_ = json.Unmarshal(job.PayloadJson, &opts)
		jid := job.ID
		return s.executeDomainPurge(jobCtx, domID, &jid, opts)
	default:
		return fmt.Errorf("unknown background job_type %q", job.JobType)
	}
}

func (s *server) runScheduledMaintenance(ctx context.Context) {
	mCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	// Reconcile pending analytics hours BEFORE pruning raw mail_ledger, and apply analytics retention policies.
	s.runAnalyticsMaintenancePruning(mCtx)

	// 0 disables auto-pruning (manual cleanup only).
	var trashDays, ledgerDays, auditDays, jobDays int32
	if sys, err := s.store.Q.GetSystemSettings(mCtx); err == nil {
		if sys.DomainTrashDays > 0 {
			trashDays = sys.DomainTrashDays
		}
		if sys.LedgerRetentionDays > 0 {
			ledgerDays = sys.LedgerRetentionDays
		}
		if sys.AuditRetentionDays > 0 {
			auditDays = sys.AuditRetentionDays
		}
		if sys.JobRetentionDays > 0 {
			jobDays = sys.JobRetentionDays
		}
	}

	// 1. Purge domains sitting in Trash past configured grace window.
	if trashDays > 0 {
		if expired, err := s.store.Q.ListExpiredTrashedDomains(mCtx, trashDays); err == nil {
			for _, dom := range expired {
				_ = s.executeDomainPurge(mCtx, dom.ID, nil, DomainPurgeOptions{
					DeleteLedger: true,
				})
			}
		}
	}

	// 2. Clean expired non-pending quarantine .eml blobs and aged mail ledger only when enabled (> 0 days).
	if ledgerDays > 0 {
		if expQuar, err := s.store.Q.ListExpiredQuarantineItems(mCtx, ledgerDays); err == nil {
			for _, qi := range expQuar {
				if err := s.deleteQuarantineBlobSafe(mCtx, qi.RawEmlPath); err == nil {
					_ = s.store.Q.DeleteQuarantineItemByID(mCtx, qi.ID)
				}
			}
		}
		_ = s.store.Q.PruneOldLedger(mCtx, ledgerDays)
	}

	// 3. Prune expired auth sessions, rate-limit buckets, and configured logs (> 0 days only).
	_ = s.store.Q.PruneOldMailTelemetry(mCtx)
	_ = s.store.Q.PruneExpiredSessions(mCtx)
	if auditDays > 0 {
		_ = s.store.Q.PruneOldAuditLogs(mCtx, auditDays)
	}
	if jobDays > 0 {
		_ = s.store.Q.PruneOldBackgroundJobs(mCtx, jobDays)
		_ = s.store.Q.PruneOldBackupRuns(mCtx, jobDays)
	}
	s.syncTelemetryAndOutboundIP(ctx)
}

func (s *server) registerJobRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-jobs-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/jobs",
		Summary:     "List recent background cleanup and provisioning jobs",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Limit  int32  `query:"limit" default:"25"`
		Offset int32  `query:"offset" default:"0"`
	}) (*struct {
		Body struct {
			Items  []db.BackgroundJob `json:"items"`
			Total  int64              `json:"total"`
			Limit  int32              `json:"limit"`
			Offset int32              `json:"offset"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		limit, offset := clampPagination(in.Limit, in.Offset, 25, 200)
		rows, err := s.store.Q.ListBackgroundJobs(ctx, db.ListBackgroundJobsParams{Limit: limit, Offset: offset})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		if rows == nil {
			rows = []db.BackgroundJob{}
		}
		total, _ := s.store.Q.CountBackgroundJobs(ctx)
		if int64(offset)+int64(len(rows)) > total {
			total = int64(offset) + int64(len(rows))
		}
		return &struct {
			Body struct {
				Items  []db.BackgroundJob `json:"items"`
				Total  int64              `json:"total"`
				Limit  int32              `json:"limit"`
				Offset int32              `json:"offset"`
			}
		}{Body: struct {
			Items  []db.BackgroundJob `json:"items"`
			Total  int64              `json:"total"`
			Limit  int32              `json:"limit"`
			Offset int32              `json:"offset"`
		}{Items: rows, Total: total, Limit: limit, Offset: offset}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-jobs-retry",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/jobs/{id}/retry",
		Summary:     "Retry a failed background job",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body db.BackgroundJob
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner", "admin"); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		job, err := s.store.Q.RetryBackgroundJob(ctx, id)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.kickWorker()
		return &struct{ Body db.BackgroundJob }{Body: job}, nil
	})
}
