package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/dns/cloudflare"
	"github.com/rahulmanek/manekpanel/internal/mail/stalwart"
)

func validateStartupConfig(cfg config.Config) error {
	if cfg.AllowDevDefaults {
		return nil
	}
	if cfg.MasterKeyHex == "" {
		return errors.New("PANEL_MASTER_KEY is required (set PANEL_ALLOW_DEV_DEFAULTS=1 for ephemeral dev mode)")
	}
	if !cfg.HasExplicitDatabaseURL {
		return errors.New("PANEL_DATABASE_URL is required when PANEL_ALLOW_DEV_DEFAULTS is not set")
	}
	if cfg.HookBearerSecret == "" {
		return errors.New("PANEL_HOOK_SECRET is required so internal Stalwart hooks fail closed")
	}
	return nil
}

func main() {
	dumpOpenAPI := flag.String("dump-openapi", "", "Write OpenAPI 3.1 JSON schema to path and exit")
	flag.Parse()

	cfg := config.Load()

	if *dumpOpenAPI != "" {
		devBox, err := crypto.NewEphemeralBox()
		if err != nil {
			log.Fatalf("ephemeral box: %v", err)
		}
		srv := newServer(cfg, nil, devBox, nil, nil, nil)
		specBytes, err := srv.api.OpenAPI().MarshalJSON()
		if err != nil {
			log.Fatalf("marshal openapi: %v", err)
		}
		if err := os.WriteFile(*dumpOpenAPI, specBytes, 0o644); err != nil {
			log.Fatalf("write openapi: %v", err)
		}
		log.Printf("Wrote OpenAPI spec to %s", *dumpOpenAPI)
		return
	}

	if err := validateStartupConfig(cfg); err != nil {
		log.Fatalf("startup configuration error: %v", err)
	}

	var box *crypto.Box
	var err error
	if cfg.MasterKeyHex != "" {
		box, err = crypto.NewBoxFromHex(cfg.MasterKeyHex)
		if err != nil {
			log.Fatalf("invalid PANEL_MASTER_KEY: %v", err)
		}
	} else {
		box, err = crypto.NewEphemeralBox()
		if err != nil {
			log.Fatalf("ephemeral box: %v", err)
		}
		log.Println("WARN: PANEL_MASTER_KEY unset; using ephemeral encryption key (dev mode only)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	agent := rpc.NewClient(cfg.AgentSocketPath)
	store, err := db.Open(ctx, cfg.DatabaseURL, agent, cfg.QuarantineDir)
	if err != nil {
		log.Fatalf("connect postgresql: %v", err)
	}
	defer store.Close()

	sw := stalwart.NewClient(cfg.StalwartBaseURL, cfg.StalwartAdminKey, cfg.StalwartSMTPHost, cfg.StalwartLMTPHost)
	cf := cloudflare.NewClient()
	srv := newServer(cfg, store, box, agent, sw, cf)
	srv.startWorkerAndScheduler(ctx)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("manekpanel-api listening on http://%s", cfg.ListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
}
