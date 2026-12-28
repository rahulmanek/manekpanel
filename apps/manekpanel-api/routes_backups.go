package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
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

const apiExportsDir = "/var/lib/manekpanel/exports"

var validCapsuleFileRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,120}\.mpbak$`)

type BackupTargetDTO struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Provider      string `json:"provider"`
	Repository    string `json:"repository"`
	AccessKey     string `json:"access_key"`
	ScheduleCron  string `json:"schedule_cron"`
	RetentionDays int32  `json:"retention_days"`
	VerifyDataPct int32  `json:"verify_data_pct"`
	ExcludeGlobs  string `json:"exclude_globs"`
}

type BackupRunDTO struct {
	ID         string           `json:"id"`
	TargetID   string           `json:"target_id,omitempty"`
	RunType    string           `json:"run_type"`
	SnapshotID string           `json:"snapshot_id"`
	Status     string           `json:"status"`
	SizeBytes  int64            `json:"size_bytes"`
	LogOutput  string           `json:"log_output"`
	Manifest   *backup.Manifest `json:"manifest,omitempty"`
	VerifiedAt *time.Time       `json:"verified_at,omitempty"`
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
}

type ExportFileDTO struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	SizeBytes int64     `json:"size_bytes"`
	ModTime   time.Time `json:"mod_time"`
}

func toBackupRunDTO(r db.BackupRun) BackupRunDTO {
	dto := BackupRunDTO{
		ID:         r.ID.String(),
		RunType:    r.RunType,
		SnapshotID: r.SnapshotID,
		Status:     r.Status,
		SizeBytes:  r.SizeBytes,
		LogOutput:  r.LogOutput,
		StartedAt:  r.StartedAt,
	}
	if tid := db.FromPgUUID(r.TargetID); tid != nil {
		dto.TargetID = tid.String()
	}
	if r.VerifiedAt.Valid {
		t := r.VerifiedAt.Time
		dto.VerifiedAt = &t
	}
	if r.FinishedAt.Valid {
		t := r.FinishedAt.Time
		dto.FinishedAt = &t
	}
	if len(r.ManifestJson) > 2 && string(r.ManifestJson) != "{}" {
		var m backup.Manifest
		if json.Unmarshal(r.ManifestJson, &m) == nil && m.FormatVersion != "" {
			dto.Manifest = &m
		}
	}
	return dto
}

func (s *server) decryptBackupTargetCreds(target db.BackupTarget) (repoPW string, envMap map[string]string, err error) {
	rawPW, err := s.box.Decrypt(target.RepoPasswordEnc)
	if err != nil {
		return "", nil, err
	}
	envMap = map[string]string{}
	if target.Provider == "s3" {
		envMap["AWS_ACCESS_KEY_ID"] = target.AccessKey
		if len(target.SecretEnc) > 0 {
			if sec, dErr := s.box.Decrypt(target.SecretEnc); dErr == nil {
				envMap["AWS_SECRET_ACCESS_KEY"] = string(sec)
			}
		}
	}
	return string(rawPW), envMap, nil
}

func toBackupTargetDTO(t db.BackupTarget) BackupTargetDTO {
	return BackupTargetDTO{
		ID:            t.ID.String(),
		Name:          t.Name,
		Provider:      t.Provider,
		Repository:    t.Repository,
		AccessKey:     t.AccessKey,
		ScheduleCron:  t.ScheduleCron,
		RetentionDays: t.RetentionDays,
		VerifyDataPct: t.VerifyDataPct,
		ExcludeGlobs:  t.ExcludeGlobs,
	}
}

func listLocalExportCapsules() []ExportFileDTO {
	entries, err := os.ReadDir(apiExportsDir)
	if err != nil {
		return []ExportFileDTO{}
	}
	out := make([]ExportFileDTO, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !validCapsuleFileRe.MatchString(e.Name()) {
			continue
		}
		if fi, fErr := e.Info(); fErr == nil {
			out = append(out, ExportFileDTO{
				Name:      e.Name(),
				Path:      filepath.Join(apiExportsDir, e.Name()),
				SizeBytes: fi.Size(),
				ModTime:   fi.ModTime().UTC(),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime.After(out[j].ModTime) })
	return out
}

func (s *server) launchAsyncBackupRun(ctx context.Context, targetID *uuid.UUID, runType string, work func(bgCtx context.Context) (snapID string, sizeBytes int64, logOut string, manifest *backup.Manifest, verified bool, runErr error)) (db.BackupRun, error) {
	runRow, err := s.store.Q.CreateBackupRun(ctx, db.CreateBackupRunParams{
		TargetID: db.ToPgUUID(targetID),
		RunType:  runType,
	})
	if err != nil {
		return db.BackupRun{}, err
	}

	parentCtx := s.appCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	go func(id uuid.UUID) {
		bgCtx, cancel := context.WithTimeout(parentCtx, 45*time.Minute)
		defer cancel()
		snapID, sizeBytes, logOut, manifest, verified, runErr := work(bgCtx)
		status := "completed"
		if runErr != nil {
			status = "failed"
			if logOut != "" {
				logOut = logOut + "\n" + runErr.Error()
			} else {
				logOut = runErr.Error()
			}
		}
		var manBytes []byte
		if manifest != nil {
			manBytes, _ = json.Marshal(manifest)
		}
		var verAt pgtype.Timestamptz
		if verified && status == "completed" {
			verAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
		}
		_, _ = s.store.Q.FinishBackupRun(context.Background(), db.FinishBackupRunParams{
			ID:           id,
			Status:       status,
			SnapshotID:   snapID,
			SizeBytes:    sizeBytes,
			LogOutput:    logOut,
			ManifestJson: manBytes,
			VerifiedAt:   verAt,
		})
	}(runRow.ID)

	return runRow, nil
}

func (s *server) registerBackupRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-list",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/backups",
		Summary:     "List Restic backup targets, run history, and local .mpbak export bundles",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie     string `header:"Cookie"`
		RunsLimit  int32  `query:"runs_limit" default:"25"`
		RunsOffset int32  `query:"runs_offset" default:"0"`
	}) (*struct {
		Body struct {
			Targets    []BackupTargetDTO `json:"targets"`
			Runs       []BackupRunDTO    `json:"runs"`
			RunsTotal  int64             `json:"runs_total"`
			RunsLimit  int32             `json:"runs_limit"`
			RunsOffset int32             `json:"runs_offset"`
			Exports    []ExportFileDTO   `json:"exports"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		targets, err := s.store.Q.ListBackupTargets(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		runsLimit, runsOffset := clampPagination(in.RunsLimit, in.RunsOffset, 25, 200)
		runs, _ := s.store.Q.ListBackupRuns(ctx, db.ListBackupRunsParams{Limit: runsLimit, Offset: runsOffset})
		runsTotal, _ := s.store.Q.CountBackupRuns(ctx)
		if int64(runsOffset)+int64(len(runs)) > runsTotal {
			runsTotal = int64(runsOffset) + int64(len(runs))
		}
		dtos := make([]BackupTargetDTO, 0, len(targets))
		for _, t := range targets {
			dtos = append(dtos, toBackupTargetDTO(t))
		}
		runDTOs := make([]BackupRunDTO, 0, len(runs))
		for _, r := range runs {
			runDTOs = append(runDTOs, toBackupRunDTO(r))
		}
		out := &struct {
			Body struct {
				Targets    []BackupTargetDTO `json:"targets"`
				Runs       []BackupRunDTO    `json:"runs"`
				RunsTotal  int64             `json:"runs_total"`
				RunsLimit  int32             `json:"runs_limit"`
				RunsOffset int32             `json:"runs_offset"`
				Exports    []ExportFileDTO   `json:"exports"`
			}
		}{}
		out.Body.Targets = dtos
		out.Body.Runs = runDTOs
		out.Body.RunsTotal = runsTotal
		out.Body.RunsLimit = runsLimit
		out.Body.RunsOffset = runsOffset
		out.Body.Exports = listLocalExportCapsules()
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-disk-status",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/backups/disk-status",
		Summary:     "Inspect free space across backup and data mounts",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body rpc.DiskSpaceResult
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return &struct{ Body rpc.DiskSpaceResult }{Body: rpc.DiskSpaceResult{Mounts: []backup.DiskMountInfo{}}}, nil
		}
		res, err := s.agent.DiskSpaceStatus(ctx)
		if err != nil {
			return nil, huma.Error503ServiceUnavailable(err.Error())
		}
		return &struct{ Body rpc.DiskSpaceResult }{Body: *res}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-create",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/backups",
		Summary:     "Create an encrypted Restic backup target (local or S3/R2)",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Name          string `json:"name" minLength:"1"`
			Provider      string `json:"provider" enum:"local,s3"`
			Repository    string `json:"repository" minLength:"1"`
			AccessKey     string `json:"access_key,omitempty"`
			SecretKey     string `json:"secret_key,omitempty"`
			RepoPassword  string `json:"repo_password" minLength:"8"`
			ScheduleCron  string `json:"schedule_cron" default:"0 2 * * *"`
			RetentionDays int32  `json:"retention_days" default:"14"`
			VerifyDataPct int32  `json:"verify_data_pct" default:"2"`
			ExcludeGlobs  string `json:"exclude_globs,omitempty"`
		}
	}) (*struct {
		Body BackupTargetDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(in.Body.Repository, "\x00\r\n") || strings.HasPrefix(strings.TrimSpace(in.Body.Repository), "-") {
			return nil, huma.Error400BadRequest("invalid backup repository")
		}
		if _, gErr := backup.SanitizeExcludeGlobs(in.Body.ExcludeGlobs); gErr != nil {
			return nil, huma.Error400BadRequest(gErr.Error())
		}
		var secEnc []byte
		if in.Body.SecretKey != "" {
			secEnc, err = s.box.Encrypt([]byte(in.Body.SecretKey))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		pwEnc, err := s.box.Encrypt([]byte(in.Body.RepoPassword))
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		pct := in.Body.VerifyDataPct
		if pct < 0 || pct > 100 {
			return nil, huma.Error400BadRequest("verify_data_pct must be between 0 and 100")
		}
		t, err := s.store.Q.CreateBackupTarget(ctx, db.CreateBackupTargetParams{
			TenantID:        db.ToPgUUID(&u.TenantID),
			Name:            in.Body.Name,
			Provider:        in.Body.Provider,
			Repository:      in.Body.Repository,
			AccessKey:       in.Body.AccessKey,
			SecretEnc:       secEnc,
			RepoPasswordEnc: pwEnc,
			ScheduleCron:    in.Body.ScheduleCron,
			RetentionDays:   in.Body.RetentionDays,
			VerifyDataPct:   pct,
			ExcludeGlobs:    strings.TrimSpace(in.Body.ExcludeGlobs),
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_target_create", "backup_target", t.ID.String(), map[string]any{"name": t.Name})
		return &struct{ Body BackupTargetDTO }{Body: toBackupTargetDTO(t)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/backups/{id}",
		Summary:     "Update a Restic backup target without losing run history",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			Name          string `json:"name" minLength:"1"`
			Provider      string `json:"provider" enum:"local,s3"`
			Repository    string `json:"repository" minLength:"1"`
			AccessKey     string `json:"access_key,omitempty"`
			SecretKey     string `json:"secret_key,omitempty"`
			RepoPassword  string `json:"repo_password,omitempty"`
			ScheduleCron  string `json:"schedule_cron" default:"0 2 * * *"`
			RetentionDays int32  `json:"retention_days" default:"14"`
			VerifyDataPct int32  `json:"verify_data_pct" default:"2"`
			ExcludeGlobs  string `json:"exclude_globs,omitempty"`
		}
	}) (*struct {
		Body BackupTargetDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(in.Body.Repository, "\x00\r\n") || strings.HasPrefix(strings.TrimSpace(in.Body.Repository), "-") {
			return nil, huma.Error400BadRequest("invalid backup repository")
		}
		if _, gErr := backup.SanitizeExcludeGlobs(in.Body.ExcludeGlobs); gErr != nil {
			return nil, huma.Error400BadRequest(gErr.Error())
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		pct := in.Body.VerifyDataPct
		if pct < 0 || pct > 100 {
			return nil, huma.Error400BadRequest("verify_data_pct must be between 0 and 100")
		}
		var secEnc, pwEnc []byte
		if in.Body.SecretKey != "" {
			secEnc, err = s.box.Encrypt([]byte(in.Body.SecretKey))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if in.Body.RepoPassword != "" {
			if len(in.Body.RepoPassword) < 8 {
				return nil, huma.Error400BadRequest("repo_password must be at least 8 characters")
			}
			pwEnc, err = s.box.Encrypt([]byte(in.Body.RepoPassword))
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		t, err := s.store.Q.UpdateBackupTarget(ctx, db.UpdateBackupTargetParams{
			ID:              id,
			Name:            in.Body.Name,
			Provider:        in.Body.Provider,
			Repository:      in.Body.Repository,
			AccessKey:       in.Body.AccessKey,
			SecretEnc:       secEnc,
			RepoPasswordEnc: pwEnc,
			ScheduleCron:    in.Body.ScheduleCron,
			RetentionDays:   in.Body.RetentionDays,
			VerifyDataPct:   pct,
			ExcludeGlobs:    strings.TrimSpace(in.Body.ExcludeGlobs),
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_target_update", "backup_target", t.ID.String(), map[string]any{"name": t.Name})
		return &struct{ Body BackupTargetDTO }{Body: toBackupTargetDTO(t)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-run",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/backups/{id}/run",
		Summary:     "Start an async full-stack Restic backup run",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body BackupRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		tid, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		target, err := s.store.Q.GetBackupTarget(ctx, tid)
		if err != nil {
			return nil, huma.Error404NotFound("backup target not found")
		}
		repoPW, envMap, err := s.decryptBackupTargetCreds(target)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		host := s.effectiveHostname(ctx)
		brand := s.effectiveBrandName(ctx)
		ver := version.Current().Version

		runRow, err := s.launchAsyncBackupRun(ctx, &tid, "backup", func(bgCtx context.Context) (string, int64, string, *backup.Manifest, bool, error) {
			res, runErr := s.agent.RunBackup(bgCtx, rpc.BackupRunParams{
				Repository:    target.Repository,
				RepoPassword:  repoPW,
				Env:           envMap,
				RetentionDays: target.RetentionDays,
				ExcludeGlobs:  target.ExcludeGlobs,
				PanelHostname: host,
				PanelBrand:    brand,
				PanelVersion:  ver,
			})
			if runErr != nil {
				return "", 0, "", nil, false, runErr
			}
			return res.SnapshotID, res.SizeBytes, res.Output, res.Manifest, false, nil
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_run_started", "backup_run", runRow.ID.String(), map[string]any{"target": target.Name})
		return &struct{ Body BackupRunDTO }{Body: toBackupRunDTO(runRow)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-snapshots",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/backups/{id}/snapshots",
		Summary:     "List restorable snapshots inside a Restic repository",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Items []rpc.BackupSnapshotInfo `json:"items"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		tid, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		target, err := s.store.Q.GetBackupTarget(ctx, tid)
		if err != nil {
			return nil, huma.Error404NotFound("backup target not found")
		}
		repoPW, envMap, err := s.decryptBackupTargetCreds(target)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		snaps, err := s.agent.ListBackupSnapshots(ctx, rpc.BackupRepoParams{
			Repository:   target.Repository,
			RepoPassword: repoPW,
			Env:          envMap,
		})
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct {
			Body struct {
				Items []rpc.BackupSnapshotInfo `json:"items"`
			}
		}{Body: struct {
			Items []rpc.BackupSnapshotInfo `json:"items"`
		}{Items: snaps}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-verify",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/backups/{id}/verify",
		Summary:     "Run non-destructive integrity verification on a Restic repository",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body BackupRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		tid, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		target, err := s.store.Q.GetBackupTarget(ctx, tid)
		if err != nil {
			return nil, huma.Error404NotFound("backup target not found")
		}
		repoPW, envMap, err := s.decryptBackupTargetCreds(target)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		runRow, err := s.launchAsyncBackupRun(ctx, &tid, "verify", func(bgCtx context.Context) (string, int64, string, *backup.Manifest, bool, error) {
			res, vErr := s.agent.VerifyBackup(bgCtx, rpc.BackupVerifyParams{
				Repository:   target.Repository,
				RepoPassword: repoPW,
				Env:          envMap,
				ReadDataPct:  target.VerifyDataPct,
			})
			if vErr != nil {
				out := ""
				if res != nil {
					out = res.Output
				}
				return "", 0, out, nil, false, vErr
			}
			return "check", res.SizeBytes, res.Output, nil, res.OK, nil
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_verify", "backup_run", runRow.ID.String(), map[string]any{"target": target.Name})
		return &struct{ Body BackupRunDTO }{Body: toBackupRunDTO(runRow)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-restore",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/backups/{id}/restore",
		Summary:     "Start async full or granular restore from a Restic snapshot",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
		Body   struct {
			SnapshotID   string `json:"snapshot_id" minLength:"6"`
			Scope        string `json:"scope" enum:"full,mail,websites,website,databases"`
			DomainFilter string `json:"domain_filter,omitempty"`
		}
	}) (*struct {
		Body BackupRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		tid, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		target, err := s.store.Q.GetBackupTarget(ctx, tid)
		if err != nil {
			return nil, huma.Error404NotFound("backup target not found")
		}
		repoPW, envMap, err := s.decryptBackupTargetCreds(target)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		runRow, err := s.launchAsyncBackupRun(ctx, &tid, "restore", func(bgCtx context.Context) (string, int64, string, *backup.Manifest, bool, error) {
			res, rErr := s.agent.RestoreBackup(bgCtx, rpc.BackupRestoreParams{
				Repository:   target.Repository,
				RepoPassword: repoPW,
				Env:          envMap,
				SnapshotID:   strings.TrimSpace(in.Body.SnapshotID),
				Scope:        in.Body.Scope,
				DomainFilter: strings.TrimSpace(in.Body.DomainFilter),
			})
			if rErr != nil {
				return in.Body.SnapshotID, 0, "", nil, false, rErr
			}
			out := res.Output
			if len(res.Warnings) > 0 {
				out += "\nWarnings:\n- " + strings.Join(res.Warnings, "\n- ")
			}
			return in.Body.SnapshotID, 0, out, res.Manifest, false, nil
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_restore", "backup_run", runRow.ID.String(), map[string]any{"snapshot": in.Body.SnapshotID, "scope": in.Body.Scope})
		return &struct{ Body BackupRunDTO }{Body: toBackupRunDTO(runRow)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-export",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/backup-capsules/export",
		Summary:     "Create a portable encrypted .mpbak full-server export bundle",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Scope        string `json:"scope" default:"full" enum:"full,mail,websites,website,databases"`
			DomainFilter string `json:"domain_filter,omitempty"`
			Passphrase   string `json:"passphrase,omitempty"`
			ExcludeGlobs string `json:"exclude_globs,omitempty"`
		}
	}) (*struct {
		Body BackupRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		if _, gErr := backup.SanitizeExcludeGlobs(in.Body.ExcludeGlobs); gErr != nil {
			return nil, huma.Error400BadRequest(gErr.Error())
		}
		host := s.effectiveHostname(ctx)
		brand := s.effectiveBrandName(ctx)
		ver := version.Current().Version
		safeHost := strings.NewReplacer("/", "-", "\\", "-", " ", "-").Replace(host)
		if safeHost == "" {
			safeHost = "manekpanel"
		}
		fname := fmt.Sprintf("%s-%s-%s.mpbak", safeHost, in.Body.Scope, time.Now().UTC().Format("20060102-150405"))
		outPath := filepath.Join(apiExportsDir, fname)

		runRow, err := s.launchAsyncBackupRun(ctx, nil, "export", func(bgCtx context.Context) (string, int64, string, *backup.Manifest, bool, error) {
			res, eErr := s.agent.ExportCapsule(bgCtx, rpc.CapsuleExportParams{
				OutputPath:    outPath,
				Passphrase:    in.Body.Passphrase,
				Scope:         in.Body.Scope,
				DomainFilter:  strings.TrimSpace(in.Body.DomainFilter),
				ExcludeGlobs:  in.Body.ExcludeGlobs,
				PanelHostname: host,
				PanelBrand:    brand,
				PanelVersion:  ver,
			})
			if eErr != nil {
				return fname, 0, "", nil, false, eErr
			}
			return filepath.Base(res.FilePath), res.SizeBytes, res.Output, res.Manifest, false, nil
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_export", "backup_run", runRow.ID.String(), map[string]any{"file": fname, "scope": in.Body.Scope})
		return &struct{ Body BackupRunDTO }{Body: toBackupRunDTO(runRow)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-import",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/backup-capsules/import",
		Summary:     "Import & restore a portable .mpbak bundle from server path",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			InputPath    string `json:"input_path" minLength:"7"`
			Passphrase   string `json:"passphrase,omitempty"`
			Scope        string `json:"scope" default:"full" enum:"full,mail,websites,website,databases"`
			DomainFilter string `json:"domain_filter,omitempty"`
		}
	}) (*struct {
		Body BackupRunDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		cleanIn := filepath.Clean(strings.TrimSpace(in.Body.InputPath))
		if !strings.HasSuffix(strings.ToLower(cleanIn), ".mpbak") || (!strings.HasPrefix(cleanIn, apiExportsDir+"/") && !strings.HasPrefix(cleanIn, "/var/backups/")) {
			return nil, huma.Error400BadRequest("input_path must be a .mpbak file inside /var/backups/ or " + apiExportsDir)
		}
		runRow, err := s.launchAsyncBackupRun(ctx, nil, "import", func(bgCtx context.Context) (string, int64, string, *backup.Manifest, bool, error) {
			res, iErr := s.agent.ImportCapsule(bgCtx, rpc.CapsuleImportParams{
				InputPath:    cleanIn,
				Passphrase:   in.Body.Passphrase,
				Scope:        in.Body.Scope,
				DomainFilter: strings.TrimSpace(in.Body.DomainFilter),
			})
			if iErr != nil {
				return filepath.Base(cleanIn), 0, "", nil, false, iErr
			}
			out := res.Output
			if len(res.Warnings) > 0 {
				out += "\nWarnings:\n- " + strings.Join(res.Warnings, "\n- ")
			}
			return filepath.Base(cleanIn), 0, out, res.Manifest, false, nil
		})
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		s.audit(ctx, &u.ID, "admin.backup_import", "backup_run", runRow.ID.String(), map[string]any{"file": filepath.Base(cleanIn), "scope": in.Body.Scope})
		return &struct{ Body BackupRunDTO }{Body: toBackupRunDTO(runRow)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-export-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/admin/backup-capsules/files/{name}",
		Summary:     "Delete a local .mpbak export archive to free disk space",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Name   string `path:"name"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		if !validCapsuleFileRe.MatchString(in.Name) {
			return nil, huma.Error400BadRequest("invalid export filename")
		}
		_ = os.Remove(filepath.Join(apiExportsDir, in.Name))
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-backups-delete",
		Method:      http.MethodDelete,
		Path:        "/api/v1/admin/backups/{id}",
		Summary:     "Delete a backup target",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		ID     string `path:"id"`
	}) (*struct {
		Body struct {
			Deleted bool `json:"deleted"`
		}
	}, error) {
		if _, err := s.requireRole(ctx, in.Cookie, "owner"); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(in.ID)
		if err != nil {
			return nil, huma.Error400BadRequest("invalid uuid")
		}
		if err := s.store.Q.DeleteBackupTarget(ctx, id); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct {
			Body struct {
				Deleted bool `json:"deleted"`
			}
		}{Body: struct {
			Deleted bool `json:"deleted"`
		}{Deleted: true}}, nil
	})

	// Streaming download for generated .mpbak export capsules (Owner only).
	s.mux.HandleFunc("GET /api/v1/admin/backup-capsules/files/{name}", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.requireRole(r.Context(), r.Header.Get("Cookie"), "owner"); err != nil {
			status := http.StatusUnauthorized
			var se huma.StatusError
			if errors.As(err, &se) {
				status = se.GetStatus()
			}
			http.Error(w, "forbidden", status)
			return
		}
		name := r.PathValue("name")
		if !validCapsuleFileRe.MatchString(name) {
			http.Error(w, "invalid capsule filename", http.StatusBadRequest)
			return
		}
		fullPath := filepath.Join(apiExportsDir, name)
		fi, err := os.Stat(fullPath)
		if err != nil || fi.IsDir() {
			http.Error(w, "export file not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, fullPath)
	})

	// Streaming upload for browser .mpbak capsule imports up to 4 GiB (zero RAM buffering).
	s.mux.HandleFunc("POST /api/v1/admin/backup-capsules/import/upload", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.requireRole(r.Context(), r.Header.Get("Cookie"), "owner"); err != nil {
			status := http.StatusUnauthorized
			var se huma.StatusError
			if errors.As(err, &se) {
				status = se.GetStatus()
			}
			http.Error(w, "forbidden", status)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4*1024*1024*1024+16*1024*1024)
		mr, err := r.MultipartReader()
		if err != nil {
			http.Error(w, "expected multipart upload", http.StatusBadRequest)
			return
		}
		if err := os.MkdirAll(apiExportsDir, 0o750); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for {
			part, pErr := mr.NextPart()
			if pErr == io.EOF {
				break
			}
			if pErr != nil {
				http.Error(w, pErr.Error(), http.StatusBadRequest)
				return
			}
			if part.FormName() != "file" {
				_ = part.Close()
				continue
			}
			base := filepath.Base(strings.TrimSpace(part.FileName()))
			if !validCapsuleFileRe.MatchString(base) {
				_ = part.Close()
				http.Error(w, "uploaded filename must be alphanumeric and end in .mpbak", http.StatusBadRequest)
				return
			}
			dstName := fmt.Sprintf("uploaded-%d-%s", time.Now().UTC().Unix(), base)
			dstPath := filepath.Join(apiExportsDir, dstName)
			tmpPath := dstPath + ".tmp"
			f, fErr := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
			if fErr != nil {
				_ = part.Close()
				http.Error(w, fErr.Error(), http.StatusInternalServerError)
				return
			}
			n, cpErr := io.Copy(f, part)
			_ = f.Close()
			_ = part.Close()
			if cpErr != nil {
				_ = os.Remove(tmpPath)
				http.Error(w, cpErr.Error(), http.StatusBadRequest)
				return
			}
			if rErr := os.Rename(tmpPath, dstPath); rErr != nil {
				_ = os.Remove(tmpPath)
				http.Error(w, rErr.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"input_path": dstPath,
				"file_name":  dstName,
				"size_bytes": n,
			})
			return
		}
		http.Error(w, "missing file field", http.StatusBadRequest)
	})
}
