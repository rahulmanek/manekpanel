package cpanel

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
)

// DomainSeed captures fast pre-flight metadata for one cPanel domain before deep Maildir scanning.
type DomainSeed struct {
	DomainName  string
	CPanelUser  string
	DomainType  string
	HomeDir     string
	MailRouting string
	IsSuspended bool
}

// ServerPreflight holds fast initial discovery metadata (<2s over SSH) so HTTP callers never time out.
type ServerPreflight struct {
	Hostname      string
	CPanelVersion string
	Seeds         []DomainSeed
}

// ProgressCallback is called as each domain finishes scanning (safe for live DB + UI progress updates).
type ProgressCallback func(doneCount, totalDomains int, dom DiscoveredDomain)

// PreflightDiscover connects via SSH/SFTP, reads system domain maps quickly, and returns an open SSHClient + seeds.
func PreflightDiscover(ctx context.Context, cfg SourceConnConfig) (*SSHClient, *ServerPreflight, error) {
	cli, err := ConnectSSH(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}

	pre := &ServerPreflight{}
	if hn, _, hErr := cli.RunCommand(ctx, "hostname -f 2>/dev/null || hostname"); hErr == nil {
		pre.Hostname = strings.TrimSpace(hn)
	}
	if verBytes, vErr := cli.ReadFile("/usr/local/cpanel/version", 4096); vErr == nil {
		pre.CPanelVersion = strings.TrimSpace(string(verBytes))
	}

	userHomes := map[string]string{}
	if passwdBytes, err := cli.ReadFile("/etc/passwd", 4*1024*1024); err == nil {
		userHomes = ParseEtcPasswdHomes(string(passwdBytes))
	}
	trueDomains := map[string]string{}
	if b, err := cli.ReadFile("/etc/trueuserdomains", 4*1024*1024); err == nil {
		trueDomains = ParseTrueUserDomains(string(b))
	}
	userDomains := map[string]string{}
	if b, err := cli.ReadFile("/etc/userdomains", 4*1024*1024); err == nil {
		userDomains = ParseTrueUserDomains(string(b))
	}
	userDataDomains := map[string]UserDomainMeta{}
	if b, err := cli.ReadFile("/etc/userdatadomains", 4*1024*1024); err == nil {
		userDataDomains = ParseUserDataDomains(string(b))
	}
	remoteDomains := map[string]bool{}
	if b, err := cli.ReadFile("/etc/remotedomains", 4*1024*1024); err == nil {
		remoteDomains = ParseDomainSet(string(b))
	}
	suspendedUsers := map[string]bool{}
	if entries, err := cli.SFTP.ReadDir("/var/cpanel/suspended"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				suspendedUsers[e.Name()] = true
			}
		}
	}

	domainOwner := make(map[string]string)
	domainType := make(map[string]string)
	for d, u := range userDomains {
		if u == "nobody" || strings.HasPrefix(d, "*") {
			continue
		}
		domainOwner[d] = u
		domainType[d] = "addon"
	}
	for d, u := range trueDomains {
		domainOwner[d] = u
		domainType[d] = "main"
	}
	for d, meta := range userDataDomains {
		if meta.CPanelUser != "" && meta.CPanelUser != "nobody" {
			domainOwner[d] = meta.CPanelUser
			domainType[d] = meta.DomainType
		}
	}

	if len(domainOwner) == 0 {
		cli.Close()
		return nil, nil, fmt.Errorf("no cPanel domains found in /etc/trueuserdomains or /etc/userdomains on %s", cfg.Host)
	}

	sortedDomains := make([]string, 0, len(domainOwner))
	for d := range domainOwner {
		sortedDomains = append(sortedDomains, d)
	}
	sort.Strings(sortedDomains)

	pre.Seeds = make([]DomainSeed, 0, len(sortedDomains))
	for _, domName := range sortedDomains {
		cpUser := domainOwner[domName]
		homeDir := userHomes[cpUser]
		if homeDir == "" {
			homeDir = "/home/" + cpUser
		}
		routing := "local"
		if remoteDomains[domName] {
			routing = "remote"
		}
		pre.Seeds = append(pre.Seeds, DomainSeed{
			DomainName:  domName,
			CPanelUser:  cpUser,
			DomainType:  domainType[domName],
			HomeDir:     homeDir,
			MailRouting: routing,
			IsSuspended: suspendedUsers[cpUser],
		})
	}

	return cli, pre, nil
}

// ScanDomainsWithProgress scans the given ServerPreflight seeds concurrently across pooled SFTP sessions.
func ScanDomainsWithProgress(
	ctx context.Context,
	cli *SSHClient,
	pre *ServerPreflight,
	roundcubeMode string,
	onDomain ProgressCallback,
) (*DiscoveredServer, error) {
	return ScanSeedsWithProgress(ctx, cli, pre.Seeds, pre.Hostname, pre.CPanelVersion, roundcubeMode, onDomain)
}

// ScanSeedsWithProgress scans an arbitrary subset of DomainSeeds concurrently over 1 SSH connection.
func ScanSeedsWithProgress(
	ctx context.Context,
	cli *SSHClient,
	seeds []DomainSeed,
	hostname, cpanelVersion, roundcubeMode string,
	onDomain ProgressCallback,
) (*DiscoveredServer, error) {
	out := &DiscoveredServer{
		Hostname:         hostname,
		CPanelVersion:    cpanelVersion,
		RoundcubeBackend: "none",
	}

	rcMode := strings.ToLower(strings.TrimSpace(roundcubeMode))
	if rcMode == "" {
		rcMode = "auto"
	}

	// Probe global MySQL roundcube BEFORE launching workers so both "mysql" and "auto" modes populate
	// Roundcube identities/contacts before onDomain persists discovered mailboxes to PostgreSQL.
	var mysqlIdents map[string][]RoundcubeIdentity
	var mysqlContacts map[string][]RoundcubeContact
	var mysqlUsed bool
	if rcMode == "mysql" || rcMode == "auto" {
		mCtx, mCancel := context.WithTimeout(ctx, 12*time.Second)
		mysqlIdents, mysqlContacts, mysqlUsed = ExtractRoundcubeMySQLOverSSH(mCtx, cli)
		mCancel()
	}

	workerCount := 8
	if len(seeds) < workerCount {
		workerCount = len(seeds)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	type indexedSeed struct {
		idx  int
		seed DomainSeed
	}
	seedCh := make(chan indexedSeed, len(seeds))
	for i, sd := range seeds {
		seedCh <- indexedSeed{idx: i, seed: sd}
	}
	close(seedCh)

	results := make([]DiscoveredDomain, len(seeds))
	var (
		mu             sync.Mutex
		doneCount      int
		foundAnySQLite bool
		foundAnyMySQL  = mysqlUsed
		now            = time.Now()
	)

	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sftpCli, sErr := sftp.NewClient(cli.Client, sftp.UseConcurrentReads(true))
			if sErr != nil {
				sftpCli = cli.SFTP
			} else {
				defer sftpCli.Close()
			}

			for item := range seedCh {
				if ctx.Err() != nil {
					return
				}
				dom, usedSQLite := scanOneDomain(ctx, sftpCli, item.seed, rcMode, mysqlUsed, mysqlIdents, mysqlContacts, now)
				mu.Lock()
				if ctx.Err() != nil {
					mu.Unlock()
					return
				}
				results[item.idx] = dom
				if usedSQLite {
					foundAnySQLite = true
				}
				doneCount++
				curDone := doneCount
				mu.Unlock()

				if ctx.Err() == nil && onDomain != nil {
					onDomain(curDone, len(seeds), dom)
				}
			}
		}()
	}
	wg.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	out.Domains = results
	switch {
	case foundAnySQLite && foundAnyMySQL:
		out.RoundcubeBackend = "mixed"
	case foundAnySQLite:
		out.RoundcubeBackend = "sqlite"
	case foundAnyMySQL:
		out.RoundcubeBackend = "mysql"
	default:
		out.RoundcubeBackend = "none"
	}

	return out, nil
}

func scanOneDomain(
	ctx context.Context,
	sftpCli *sftp.Client,
	seed DomainSeed,
	rcMode string,
	mysqlUsed bool,
	mysqlIdents map[string][]RoundcubeIdentity,
	mysqlContacts map[string][]RoundcubeContact,
	now time.Time,
) (DiscoveredDomain, bool) {
	dom := DiscoveredDomain{
		DomainName:  seed.DomainName,
		CPanelUser:  seed.CPanelUser,
		DomainType:  seed.DomainType,
		HomeDir:     seed.HomeDir,
		MailRouting: seed.MailRouting,
		IsSuspended: seed.IsSuspended,
	}
	if dom.MailRouting == "remote" {
		dom.Warnings = append(dom.Warnings, "Marked under /etc/remotedomains in cPanel (MX pointed elsewhere)")
	}
	if dom.IsSuspended {
		dom.Warnings = append(dom.Warnings, "cPanel account "+seed.CPanelUser+" is suspended")
	}

	autorespondActive := map[string]bool{}
	if valBytes, err := sftpReadBounded(sftpCli, "/etc/valiases/"+seed.DomainName, 2*1024*1024); err == nil {
		catchAll, aliases, arMap, valWarns := ParseValiasesFile(seed.DomainName, string(valBytes))
		dom.CatchAllEmail = catchAll
		dom.Aliases = aliases
		autorespondActive = arMap
		dom.Warnings = append(dom.Warnings, valWarns...)
	}

	etcDomDir := JoinClean(seed.HomeDir, "etc", seed.DomainName)
	shadowMap := map[string]ShadowEntry{}
	shBytes, shErr := sftpReadBounded(sftpCli, JoinClean(etcDomDir, "shadow"), 2*1024*1024)
	if shErr == nil {
		shadowMap = ParseShadowFile(string(shBytes))
	}
	passwdSet := map[string]bool{}
	pwBytes, pwErr := sftpReadBounded(sftpCli, JoinClean(etcDomDir, "passwd"), 2*1024*1024)
	if pwErr == nil {
		for lp := range ParseEtcPasswdHomes(string(pwBytes)) {
			clean := strings.ToLower(strings.TrimSpace(lp))
			if clean != "" {
				passwdSet[clean] = true
			}
		}
	}
	// Only treat missing shadow/passwd entries as deleted when at least one cPanel auth file was readable (or confirmed absent).
	shadowAuthoritative := shErr == nil || os.IsNotExist(shErr) || pwErr == nil || os.IsNotExist(pwErr)

	quotaMap := map[string]int64{}
	if qBytes, err := sftpReadBounded(sftpCli, JoinClean(etcDomDir, "quota"), 2*1024*1024); err == nil {
		quotaMap = ParseQuotaFile(string(qBytes))
	}

	mailDomDir := JoinClean(seed.HomeDir, "mail", seed.DomainName)
	localSet := make(map[string]bool)
	localParts := make([]string, 0)
	for lp := range shadowMap {
		localSet[lp] = true
		localParts = append(localParts, lp)
	}
	for lp := range passwdSet {
		if !localSet[lp] {
			localSet[lp] = true
			localParts = append(localParts, lp)
		}
	}
	if mailEntries, err := sftpCli.ReadDir(mailDomDir); err == nil {
		for _, e := range mailEntries {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				lp := strings.ToLower(e.Name())
				if !localSet[lp] && lp != "cur" && lp != "new" && lp != "tmp" {
					localSet[lp] = true
					localParts = append(localParts, lp)
				}
			}
		}
	}
	sort.Strings(localParts)

	foundSQLite := false
	for _, lp := range localParts {
		if ctx.Err() != nil {
			break
		}
		emailAddr := lp + "@" + seed.DomainName
		sh, inShadow := shadowMap[lp]
		inAccountFile := inShadow || passwdSet[lp]
		maildirPath := JoinClean(mailDomDir, lp)
		folders, totMsgs, totBytes := ScanRemoteMaildirSFTP(sftpCli, maildirPath)
		// Skip leftover/deleted Maildir directories that have neither a cPanel account entry nor any messages.
		if shadowAuthoritative && !shouldIncludeDiscoveredMailbox(inAccountFile, totMsgs) {
			continue
		}

		quotaBytes := quotaMap[lp]
		if quotaBytes == 0 {
			if mdsBytes, err := sftpReadBounded(sftpCli, JoinClean(maildirPath, "maildirsize"), 64*1024); err == nil {
				quotaBytes = ParseMaildirSizeQuota(string(mdsBytes))
			}
		}

		mb := DiscoveredMailbox{
			Email:       emailAddr,
			LocalPart:   lp,
			DomainName:  seed.DomainName,
			CPanelUser:  seed.CPanelUser,
			MaildirPath: maildirPath,
			ShadowHash:  sh.Hash,
			IsLocked:    sh.Locked || dom.IsSuspended,
			QuotaBytes:  quotaBytes,
			Folders:     folders,
			SourceMsgs:  totMsgs,
			SourceBytes: totBytes,
		}
		if !inAccountFile {
			mb.IsLocked = true
			mb.Warnings = append(mb.Warnings, fmt.Sprintf("Orphaned Maildir folder (no active cPanel account; %d archived messages found); account will be imported disabled", totMsgs))
		} else if sh.Hash == "" {
			mb.IsLocked = true
			mb.Warnings = append(mb.Warnings, "No shadow password entry found; account will be imported disabled")
		} else if sh.Locked {
			mb.Warnings = append(mb.Warnings, "Password locked/suspended in cPanel shadow")
		}

		arPath := JoinClean(seed.HomeDir, ".autorespond", emailAddr)
		if arBytes, err := sftpReadBounded(sftpCli, arPath, 512*1024); err == nil {
			mb.Autoresponder = ParseAutoresponderFile(string(arBytes), autorespondActive[emailAddr], now)
		} else if autorespondActive[emailAddr] {
			mb.Warnings = append(mb.Warnings, "Autoresponder pipe exists in /etc/valiases but ~/.autorespond file is missing")
		}

		if fBytes, err := sftpReadBounded(sftpCli, JoinClean(etcDomDir, lp, "filter.yaml"), 1024*1024); err == nil {
			filters, fErr := ParseFilterYAML(string(fBytes))
			if fErr != nil {
				mb.Warnings = append(mb.Warnings, "Could not parse filter.yaml: "+fErr.Error())
			} else {
				mb.Filters = filters
				for _, flt := range filters {
					if !flt.Supported {
						mb.Warnings = append(mb.Warnings, "Filter \""+flt.Name+"\": "+flt.Warning)
					}
				}
			}
		}

		if rcMode != "none" && rcMode != "mysql" {
			idents, contacts, hasFile, rErr := readRemoteRoundcubeSQLite(ctx, sftpCli, etcDomDir, lp, emailAddr)
			if hasFile {
				foundSQLite = true
			}
			if rErr != nil {
				mb.Warnings = append(mb.Warnings, "Roundcube SQLite read warning: "+rErr.Error())
			} else if hasFile {
				mb.Identities = idents
				mb.Contacts = contacts
			}
		}
		if len(mb.Identities) == 0 && mysqlUsed {
			mb.Identities = mysqlIdents[emailAddr]
		}
		if len(mb.Contacts) == 0 && mysqlUsed {
			mb.Contacts = mysqlContacts[emailAddr]
		}

		dom.Mailboxes = append(dom.Mailboxes, mb)
	}
	return dom, foundSQLite
}

func shouldIncludeDiscoveredMailbox(inShadow bool, sourceMsgs int) bool {
	return inShadow || sourceMsgs > 0
}

func readRemoteRoundcubeSQLite(ctx context.Context, sftpCli *sftp.Client, etcDomDir, localPart, emailAddr string) (idents []RoundcubeIdentity, contacts []RoundcubeContact, found bool, err error) {
	rcDBPath := JoinClean(etcDomDir, localPart+".rcube.db")
	rcBytes, err := sftpReadBounded(sftpCli, rcDBPath, 64*1024*1024)
	if err != nil || len(rcBytes) == 0 {
		return nil, nil, false, nil
	}
	tmpDir, tErr := os.MkdirTemp("", "sp-rc-*")
	if tErr != nil {
		// Fallback inside ReadWritePaths when ProtectSystem=strict lacks PrivateTmp.
		fbBase := "/var/lib/manekpanel/tmp"
		_ = os.MkdirAll(fbBase, 0o750)
		tmpDir, tErr = os.MkdirTemp(fbBase, "sp-rc-*")
		if tErr != nil {
			return nil, nil, true, tErr
		}
	}
	defer os.RemoveAll(tmpDir)

	localDB := filepath.Join(tmpDir, "rcube.db")
	if wErr := os.WriteFile(localDB, rcBytes, 0o600); wErr != nil {
		return nil, nil, true, wErr
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if aux, aErr := sftpReadBounded(sftpCli, rcDBPath+suffix, 16*1024*1024); aErr == nil && len(aux) > 0 {
			_ = os.WriteFile(localDB+suffix, aux, 0o600)
		}
	}
	idents, contacts, err = ExtractRoundcubeSQLiteFile(ctx, localDB, emailAddr)
	return idents, contacts, true, err
}

func sftpReadBounded(sftpCli *sftp.Client, remotePath string, maxBytes int64) ([]byte, error) {
	f, err := sftpCli.Open(remotePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes <= 0 {
		maxBytes = 32 * 1024 * 1024
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// Discover runs PreflightDiscover + ScanDomainsWithProgress synchronously (used by tests/CLI).
func Discover(ctx context.Context, cfg SourceConnConfig) (*DiscoveredServer, error) {
	cli, pre, err := PreflightDiscover(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer cli.Close()
	return ScanDomainsWithProgress(ctx, cli, pre, cfg.RoundcubeMode, nil)
}

// ScanRemoteMaildir walks a mailbox Maildir directory over SFTP and counts exact messages & sizes per folder.
func ScanRemoteMaildir(cli *SSHClient, maildirPath string) (folders []MaildirFolder, totalMsgs int, totalBytes int64) {
	return ScanRemoteMaildirSFTP(cli.SFTP, maildirPath)
}

// ScanRemoteMaildirSFTP walks a mailbox Maildir directory using an existing SFTP client session.
func ScanRemoteMaildirSFTP(sftpCli interface {
	ReadDir(p string) ([]os.FileInfo, error)
}, maildirPath string) (folders []MaildirFolder, totalMsgs int, totalBytes int64) {
	entries, err := sftpCli.ReadDir(maildirPath)
	if err != nil {
		return nil, 0, 0
	}

	relDirs := []string{""}
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), ".") && e.Name() != "." && e.Name() != ".." {
			relDirs = append(relDirs, e.Name())
		}
	}
	sort.Slice(relDirs[1:], func(i, j int) bool { return relDirs[1+i] < relDirs[1+j] })

	for _, rel := range relDirs {
		base := maildirPath
		if rel != "" {
			base = JoinClean(maildirPath, rel)
		}
		var count int
		var sz int64
		for _, sub := range MaildirSubdirs {
			subEntries, sErr := sftpCli.ReadDir(JoinClean(base, sub))
			if sErr != nil {
				continue
			}
			for _, fe := range subEntries {
				if fe.IsDir() {
					continue
				}
				if _, _, ok := ParseMaildirFilename(fe.Name()); ok {
					count++
					sz += fe.Size()
				}
			}
		}
		imapName, role := MapMaildirFolder(rel)
		folders = append(folders, MaildirFolder{
			MaildirRel: rel,
			IMAPName:   imapName,
			Role:       role,
			MsgCount:   count,
			SizeBytes:  sz,
		})
		totalMsgs += count
		totalBytes += sz
	}

	return folders, totalMsgs, totalBytes
}
