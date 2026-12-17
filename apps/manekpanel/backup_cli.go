package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/version"
)

func loadBackupCredsFromTarget(ctx context.Context, cfg config.Config, targetName string) (*db.Store, db.BackupTarget, string, map[string]string, error) {
	store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir)
	if err != nil {
		return nil, db.BackupTarget{}, "", nil, err
	}
	box, err := crypto.NewBoxFromHex(cfg.MasterKeyHex)
	if err != nil {
		store.Close()
		return nil, db.BackupTarget{}, "", nil, fmt.Errorf("master key: %w", err)
	}
	target, err := store.Q.GetBackupTargetByName(ctx, strings.TrimSpace(targetName))
	if err != nil {
		store.Close()
		return nil, db.BackupTarget{}, "", nil, fmt.Errorf("backup target %q not found: %w", targetName, err)
	}
	repoPW, err := box.Decrypt(target.RepoPasswordEnc)
	if err != nil {
		store.Close()
		return nil, db.BackupTarget{}, "", nil, err
	}
	envMap := map[string]string{}
	if target.Provider == "s3" {
		envMap["AWS_ACCESS_KEY_ID"] = target.AccessKey
		if len(target.SecretEnc) > 0 {
			if sec, dErr := box.Decrypt(target.SecretEnc); dErr == nil {
				envMap["AWS_SECRET_ACCESS_KEY"] = string(sec)
			}
		}
	}
	return store, target, string(repoPW), envMap, nil
}

func runBackupCLI(cfg config.Config, args []string) {
	if len(args) < 1 {
		fmt.Println("usage: manekpanel backup <run|snapshots|verify|restore> <target-name> [options]")
		os.Exit(1)
	}
	sub := args[0]
	if len(args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: manekpanel backup %s <target-name> [options]\n", sub)
		os.Exit(1)
	}
	targetName := args[1]

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()

	store, target, repoPW, envMap, err := loadBackupCredsFromTarget(ctx, cfg, targetName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERR] %v\n", err)
		os.Exit(1)
	}
	defer store.Close()

	agent := rpc.NewClient(cfg.AgentSocketPath)
	st, _ := store.Q.GetSystemSettings(ctx)

	switch sub {
	case "run":
		tid := target.ID
		runRow, _ := store.Q.CreateBackupRun(ctx, db.CreateBackupRunParams{TargetID: db.ToPgUUID(&tid), RunType: "backup"})
		fmt.Printf("[INFO] Running full-stack backup to %s (%s)...\n", target.Name, target.Repository)
		res, rErr := agent.RunBackup(ctx, rpc.BackupRunParams{
			Repository:    target.Repository,
			RepoPassword:  repoPW,
			Env:           envMap,
			RetentionDays: target.RetentionDays,
			ExcludeGlobs:  target.ExcludeGlobs,
			PanelHostname: st.PanelHostname,
			PanelBrand:    st.PanelBrandName,
			PanelVersion:  version.Current().Version,
		})
		if rErr != nil {
			if runRow.ID != ([16]byte{}) {
				_, _ = store.Q.FinishBackupRun(ctx, db.FinishBackupRunParams{ID: runRow.ID, Status: "failed", LogOutput: rErr.Error()})
			}
			fmt.Fprintf(os.Stderr, "[ERR] backup failed: %v\n", rErr)
			os.Exit(1)
		}
		var manBytes []byte
		if res.Manifest != nil {
			manBytes, _ = json.Marshal(res.Manifest)
		}
		if runRow.ID != ([16]byte{}) {
			_, _ = store.Q.FinishBackupRun(ctx, db.FinishBackupRunParams{
				ID: runRow.ID, Status: "completed", SnapshotID: res.SnapshotID, SizeBytes: res.SizeBytes, LogOutput: res.Output, ManifestJson: manBytes,
			})
		}
		fmt.Printf("[OK] Snapshot %s completed (%d MiB)\n", res.SnapshotID, res.SizeBytes/(1024*1024))

	case "snapshots":
		snaps, sErr := agent.ListBackupSnapshots(ctx, rpc.BackupRepoParams{Repository: target.Repository, RepoPassword: repoPW, Env: envMap})
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "[ERR] %v\n", sErr)
			os.Exit(1)
		}
		if len(snaps) == 0 {
			fmt.Println("No snapshots found in repository.")
			return
		}
		for _, s := range snaps {
			extra := ""
			if s.Manifest != nil {
				extra = fmt.Sprintf(" · PG=%d MariaDB=%d Sites=%d Mail=%v", len(s.Manifest.PostgresDBs), len(s.Manifest.MariaDBs), len(s.Manifest.Websites), s.Manifest.Components["mail"].OK)
			}
			fmt.Printf("%s  %s  host=%s%s\n", s.ShortID, s.Time, s.Hostname, extra)
		}

	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		pct := fs.Int("pct", int(target.VerifyDataPct), "Percentage of repo pack data to read & verify (0-100)")
		_ = fs.Parse(args[2:])
		fmt.Printf("[INFO] Verifying %s (--read-data-subset=%d%%)...\n", target.Name, *pct)
		res, vErr := agent.VerifyBackup(ctx, rpc.BackupVerifyParams{
			Repository: target.Repository, RepoPassword: repoPW, Env: envMap, ReadDataPct: int32(*pct),
		})
		if vErr != nil {
			fmt.Fprintf(os.Stderr, "[ERR] %v\n", vErr)
			os.Exit(1)
		}
		fmt.Printf("[OK] Verification passed:\n%s\n", res.Output)

	case "restore":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: manekpanel backup restore <target-name> <snapshot-id> [--scope full|mail|websites|website|databases] [--domain example.com]")
			os.Exit(1)
		}
		snapID := args[2]
		fs := flag.NewFlagSet("restore", flag.ExitOnError)
		scope := fs.String("scope", "full", "Restore scope (full, mail, websites, website, databases)")
		domainFilter := fs.String("domain", "", "Target website domain when --scope=website")
		_ = fs.Parse(args[3:])

		fmt.Printf("[INFO] Restoring snapshot %s (scope=%s)...\n", snapID, *scope)
		res, rErr := agent.RestoreBackup(ctx, rpc.BackupRestoreParams{
			Repository: target.Repository, RepoPassword: repoPW, Env: envMap, SnapshotID: snapID, Scope: *scope, DomainFilter: *domainFilter,
		})
		if rErr != nil {
			fmt.Fprintf(os.Stderr, "[ERR] restore failed: %v\n", rErr)
			os.Exit(1)
		}
		fmt.Println(res.Output)
		for _, w := range res.Warnings {
			fmt.Printf("[WARN] %s\n", w)
		}
		fmt.Println("[OK] Restore complete. Run 'manekpanel doctor' to confirm all services.")

	default:
		fmt.Fprintf(os.Stderr, "unknown backup subcommand %q\n", sub)
		os.Exit(1)
	}
}

func runExportCLI(cfg config.Config, args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	passphrase := fs.String("passphrase", "", "Optional encryption passphrase for the .mpbak bundle")
	scope := fs.String("scope", "full", "Export scope (full, mail, websites, website, databases)")
	domainFilter := fs.String("domain", "", "Website domain filter when --scope=website")
	_ = fs.Parse(args)

	outPath := fs.Arg(0)
	if outPath == "" {
		outPath = fmt.Sprintf("/var/backups/manekpanel/manekpanel-%s-%s.mpbak", *scope, time.Now().UTC().Format("20060102-150405"))
	} else if !strings.Contains(outPath, "/") {
		outPath = filepath.Join("/var/backups/manekpanel", outPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()

	var host, brand string
	if store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir); err == nil {
		if st, sErr := store.Q.GetSystemSettings(ctx); sErr == nil {
			host = st.PanelHostname
			brand = st.PanelBrandName
		}
		store.Close()
	}

	fmt.Printf("[INFO] Exporting portable ManekPanel capsule to %s (scope=%s)...\n", outPath, *scope)
	res, err := rpc.NewClient(cfg.AgentSocketPath).ExportCapsule(ctx, rpc.CapsuleExportParams{
		OutputPath:    outPath,
		Passphrase:    *passphrase,
		Scope:         *scope,
		DomainFilter:  *domainFilter,
		PanelHostname: host,
		PanelBrand:    brand,
		PanelVersion:  version.Current().Version,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERR] export failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(res.Output)
	fmt.Printf("[OK] Capsule ready: %s (%d MiB)\n", res.FilePath, res.SizeBytes/(1024*1024))
}

func runImportCLI(cfg config.Config, args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	passphrase := fs.String("passphrase", "", "Decryption passphrase if the .mpbak bundle is encrypted")
	scope := fs.String("scope", "full", "Restore scope (full, mail, websites, website, databases)")
	domainFilter := fs.String("domain", "", "Website domain filter when --scope=website")
	_ = fs.Parse(args)

	inPath := fs.Arg(0)
	if inPath == "" {
		fmt.Fprintln(os.Stderr, "usage: manekpanel import [--passphrase ...] [--scope full] <file.mpbak>")
		os.Exit(1)
	}
	if !strings.Contains(inPath, "/") {
		inPath = filepath.Join("/var/backups/manekpanel", inPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()

	fmt.Printf("[INFO] Importing portable ManekPanel capsule from %s (scope=%s)...\n", inPath, *scope)
	res, err := rpc.NewClient(cfg.AgentSocketPath).ImportCapsule(ctx, rpc.CapsuleImportParams{
		InputPath:    inPath,
		Passphrase:   *passphrase,
		Scope:        *scope,
		DomainFilter: *domainFilter,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERR] import failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(res.Output)
	for _, w := range res.Warnings {
		fmt.Printf("[WARN] %s\n", w)
	}
	_ = pgtype.UUID{}
	fmt.Println("[OK] Import completed. Run 'manekpanel doctor' to verify all services.")
}
