package db

import "embed"

// EmbeddedMigrations holds ordered SQL schema migration files for manekpanel CLI setup/migrate.
//
//go:embed migrations/*.sql
var EmbeddedMigrations embed.FS
