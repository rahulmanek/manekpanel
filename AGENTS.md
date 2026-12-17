# Agentic Coding Guardrails (`AGENTS.md`)

**Read `ARCHITECTURE.md` before making any architectural or schema changes.**

## Non-Negotiable Rules
1. **Language Purity:** Backend & host agent are **100% Go** (`go.work`). Frontend is **React + TypeScript + Vite + Tailwind + shadcn/ui**. Never introduce Node.js/Python/PHP backend services or shell-script *jugaad*.
2. **Privilege Boundary:** `manekpanel-api` must never run as `root` or execute raw shell commands. All OS/root actions go through `manekpanel-agent` via typed RPC.
3. **Zero Silent Mail Drops:** Every mail transaction (accept, block, quarantine, bounce, relay) must emit a `mail_ledger` + `mail_events` record with the exact rule/reason.
4. **Canonical Mail Store:** Never store raw email MIME bodies in custom PostgreSQL tables as a replacement for Stalwart. Use Stalwart (JMAP/IMAP/SMTP) as the canonical store and PostgreSQL for rules, routing, quarantine pointers, and telemetry.
5. **Typed Contracts:**
   - SQL queries use `sqlc` (`internal/db`). Never hand-write unverified raw SQL strings in handlers.
   - API endpoints use `huma` OpenAPI in Go, and `web/src/api` is generated from the OpenAPI spec.
6. **Secrets Hygiene:** Never hardcode or commit SSH passwords, Brevo keys, Cloudflare tokens, or DKIM private keys.
7. **Side-by-Side QA Rule:** Every new phase/feature must add real end-to-end onboarding & security-boundary tests to `QA_CHECKLIST.md` and `apps/manekpanel-api/qa_onboarding_test.go`, and pass `make test`.
