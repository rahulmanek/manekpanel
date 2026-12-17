package cpanel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net/mail"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
	"gopkg.in/yaml.v3"
)

// ShadowEntry holds one parsed mailbox line from cPanel's /home/<user>/etc/<domain>/shadow.
type ShadowEntry struct {
	LocalPart string
	Hash      string
	Locked    bool
}

// UserDomainMeta describes domain ownership and type from /etc/userdatadomains.
type UserDomainMeta struct {
	Domain     string
	CPanelUser string
	DomainType string // main, addon, sub, parked
}

// ParseTrueUserDomains parses /etc/trueuserdomains (`domain.com: cpuser`).
func ParseTrueUserDomains(data string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		dom, usr, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		dom = strings.ToLower(strings.TrimSpace(dom))
		usr = strings.TrimSpace(usr)
		if dom != "" && usr != "" {
			out[dom] = usr
		}
	}
	return out
}

// ParseUserDataDomains parses /etc/userdatadomains (`dom: user==reseller==type==maindom==docroot...`).
func ParseUserDataDomains(data string) map[string]UserDomainMeta {
	out := make(map[string]UserDomainMeta)
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		dom, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		dom = strings.ToLower(strings.TrimSpace(dom))
		parts := strings.Split(strings.TrimSpace(rest), "==")
		if len(parts) < 3 || dom == "" {
			continue
		}
		dt := strings.ToLower(strings.TrimSpace(parts[2]))
		switch dt {
		case "main", "addon", "sub", "parked":
		default:
			dt = "unknown"
		}
		out[dom] = UserDomainMeta{
			Domain:     dom,
			CPanelUser: strings.TrimSpace(parts[0]),
			DomainType: dt,
		}
	}
	return out
}

// ParseDomainSet parses /etc/localdomains or /etc/remotedomains into a lowercase set.
func ParseDomainSet(data string) map[string]bool {
	out := make(map[string]bool)
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		dom := strings.ToLower(strings.TrimSpace(sc.Text()))
		if dom != "" && !strings.HasPrefix(dom, "#") {
			out[dom] = true
		}
	}
	return out
}

// ParseEtcPasswdHomes parses /etc/passwd and returns username -> home directory.
func ParseEtcPasswdHomes(data string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, ":")
		if len(cols) >= 6 && cols[0] != "" && cols[5] != "" {
			out[cols[0]] = cols[5]
		}
	}
	return out
}

// ParseShadowFile parses cPanel per-domain shadow entries (`user:hash:...`).
func ParseShadowFile(data string) map[string]ShadowEntry {
	out := make(map[string]ShadowEntry)
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, ":")
		if len(cols) < 2 {
			continue
		}
		local := strings.ToLower(strings.TrimSpace(cols[0]))
		hash := strings.TrimSpace(cols[1])
		if local == "" {
			continue
		}
		locked := hash == "" || hash == "*" || hash == "!" || hash == "!!" || strings.HasPrefix(hash, "!") || strings.Contains(hash, "*LK*")
		out[local] = ShadowEntry{
			LocalPart: local,
			Hash:      hash,
			Locked:    locked,
		}
	}
	return out
}

// ParseQuotaFile parses cPanel `/etc/<domain>/quota` (`localpart:bytes`).
func ParseQuotaFile(data string) map[string]int64 {
	out := make(map[string]int64)
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		local, qStr, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		local = strings.ToLower(strings.TrimSpace(local))
		qStr = strings.TrimSpace(qStr)
		if local == "" || qStr == "" || strings.EqualFold(qStr, "unlimited") {
			continue
		}
		if v, err := strconv.ParseInt(qStr, 10, 64); err == nil && v >= 0 {
			out[local] = v
		}
	}
	return out
}

// ParseMaildirSizeQuota extracts total byte quota from the first line of Dovecot/Exim `maildirsize`.
func ParseMaildirSizeQuota(data string) int64 {
	firstLine, _, _ := strings.Cut(strings.TrimSpace(data), "\n")
	for _, token := range strings.Split(firstLine, ",") {
		token = strings.TrimSpace(token)
		if strings.HasSuffix(token, "S") {
			num := strings.TrimSuffix(token, "S")
			if v, err := strconv.ParseInt(num, 10, 64); err == nil && v > 0 {
				return v
			}
		}
	}
	return 0
}

// ParseValiasesFile parses `/etc/valiases/<domain>` into catch-all, forwarders, active autoresponders, and warnings.
func ParseValiasesFile(domain, data string) (catchAll string, aliases []DiscoveredAlias, autoresponders map[string]bool, warnings []string) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	autoresponders = make(map[string]bool)
	grouped := make(map[string][]string)
	order := make([]string, 0)

	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		srcRaw, dstRaw, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		src := strings.ToLower(strings.TrimSpace(srcRaw))
		dst := strings.TrimSpace(dstRaw)
		if src == "" || dst == "" {
			continue
		}
		// Normalize catch-all rules (`*: ...`)
		if src == "*" {
			lowerDst := strings.ToLower(dst)
			if strings.HasPrefix(lowerDst, ":fail:") || lowerDst == ":blackhole:" {
				// Standard default rejection / discard; catchAll remains empty
				continue
			}
			for _, part := range splitAliasTargets(dst) {
				if strings.Contains(part, "@") && !strings.HasPrefix(part, "|") && !strings.HasPrefix(part, ":") {
					catchAll = strings.ToLower(part)
					break
				}
			}
			continue
		}

		// Ensure source contains @domain
		if !strings.Contains(src, "@") {
			src = src + "@" + domain
		}

		targets := splitAliasTargets(dst)
		for _, t := range targets {
			tl := strings.ToLower(strings.TrimSpace(strings.Trim(t, `"`)))
			switch {
			case tl == "":
				continue
			case strings.Contains(tl, "/autorespond"):
				autoresponders[src] = true
			case strings.HasPrefix(tl, "|"):
				warnings = append(warnings, "Custom pipe forwarder on "+src+" omitted (manual check required)")
				aliases = append(aliases, DiscoveredAlias{
					SourceEmail: src,
					Type:        "pipe_ignored",
					RawTarget:   t,
				})
			case tl == ":blackhole:":
				aliases = append(aliases, DiscoveredAlias{SourceEmail: src, Type: "blackhole", RawTarget: t})
			case strings.HasPrefix(tl, ":fail:"):
				aliases = append(aliases, DiscoveredAlias{SourceEmail: src, Type: "fail", RawTarget: t})
			case strings.Contains(tl, "@"):
				if _, seen := grouped[src]; !seen {
					order = append(order, src)
				}
				grouped[src] = append(grouped[src], tl)
			}
		}
	}

	for _, src := range order {
		aliases = append(aliases, DiscoveredAlias{
			SourceEmail:  src,
			Destinations: dedupeStrings(grouped[src]),
			Type:         "forwarder",
		})
	}
	return catchAll, aliases, autoresponders, dedupeStrings(warnings)
}

func splitAliasTargets(raw string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for _, r := range raw {
		switch r {
		case '"':
			inQuote = !inQuote
			cur.WriteRune(r)
		case ',':
			if inQuote {
				cur.WriteRune(r)
			} else {
				if s := strings.TrimSpace(cur.String()); s != "" {
					out = append(out, s)
				}
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

// ParseAutoresponderFile parses cPanel `/home/<user>/.autorespond/<email>` RFC-style headers + body.
func ParseAutoresponderFile(data string, valiasEnabled bool, now time.Time) AutoresponderConfig {
	cfg := AutoresponderConfig{Enabled: valiasEnabled}
	normalized := strings.ReplaceAll(data, "\r\n", "\n")
	head, body, hasSep := strings.Cut(normalized, "\n\n")
	if !hasSep {
		cfg.Body = strings.TrimSpace(normalized)
		return cfg
	}
	cfg.Body = strings.TrimSpace(body)
	sc := bufio.NewScanner(strings.NewReader(head))
	for sc.Scan() {
		line := sc.Text()
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "subject":
			cfg.Subject = v
		case "start":
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
				cfg.StartUnix = ts
			}
		case "stop":
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
				cfg.StopUnix = ts
			}
		}
	}
	if valiasEnabled {
		if cfg.StartUnix > 0 && now.Unix() < cfg.StartUnix {
			cfg.Enabled = false
		}
		if cfg.StopUnix > 0 && now.Unix() > cfg.StopUnix {
			cfg.Enabled = false
		}
	}
	return cfg
}

type cpanelFilterYAML struct {
	Filter []struct {
		Filtername string `yaml:"filtername"`
		Rules      []struct {
			Match string `yaml:"match"`
			Opt   string `yaml:"opt"`
			Part  string `yaml:"part"`
			Val   string `yaml:"val"`
		} `yaml:"rules"`
		Actions []struct {
			Action string `yaml:"action"`
			Dest   string `yaml:"dest"`
		} `yaml:"actions"`
	} `yaml:"filter"`
}

// ParseFilterYAML parses cPanel `/etc/<domain>/<localpart>/filter.yaml` into ManekPanel rules.
func ParseFilterYAML(data string) ([]ConvertedFilter, error) {
	var parsed cpanelFilterYAML
	if err := yaml.Unmarshal([]byte(data), &parsed); err != nil {
		return nil, err
	}
	out := make([]ConvertedFilter, 0, len(parsed.Filter))
	for _, f := range parsed.Filter {
		cf := ConvertedFilter{
			Name:      strings.TrimSpace(f.Filtername),
			Supported: true,
			Direction: "inbound",
			MatchMode: "all",
		}
		if cf.Name == "" {
			cf.Name = "Imported Filter"
		}
		for idx, r := range f.Rules {
			if idx > 0 && strings.EqualFold(strings.TrimSpace(r.Opt), "or") {
				cf.MatchMode = "any"
			}
			cond, ok := mapCPanelFilterCond(r.Part, r.Match, r.Val)
			if !ok {
				cf.Supported = false
				cf.Warning = "Unsupported condition part/match: " + r.Part + " " + r.Match
				break
			}
			cf.Conditions = append(cf.Conditions, cond)
		}
		if cf.Supported {
			for _, a := range f.Actions {
				act, ok := mapCPanelFilterAction(a.Action, a.Dest)
				if !ok {
					cf.Supported = false
					cf.Warning = "Unsupported cPanel filter action: " + a.Action + " " + a.Dest
					break
				}
				cf.Actions = append(cf.Actions, act)
			}
		}
		if len(cf.Conditions) == 0 || len(cf.Actions) == 0 {
			if cf.Supported {
				cf.Supported = false
				cf.Warning = "Empty conditions or actions"
			}
		}
		out = append(out, cf)
	}
	return out, nil
}

func mapCPanelFilterCond(part, match, val string) (rules.Condition, bool) {
	p := strings.ToLower(strings.TrimSpace(part))
	op, ok := mapCPanelMatchOp(match)
	if !ok {
		return rules.Condition{}, false
	}
	cond := rules.Condition{Operator: op, Value: val}
	switch {
	case p == "$header_from:":
		cond.Field = "from_addr"
	case p == "$header_to:", p == "$header_cc:":
		cond.Field = "to_addr"
	case p == "$header_subject:":
		cond.Field = "subject"
	case p == "$header_reply-to:":
		cond.Field = "reply_to"
	case p == "$message_body", p == "$message_headers":
		cond.Field = "body"
	case p == "$message_size":
		cond.Field = "size_bytes"
	case p == "$header_x-spam-score:":
		cond.Field = "spam_score"
	case strings.HasPrefix(p, "$header_") && strings.HasSuffix(p, ":"):
		cond.Field = "header"
		cond.HeaderName = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(part), "$header_"), ":")
	case strings.HasPrefix(p, "$h_") && strings.HasSuffix(p, ":"):
		cond.Field = "header"
		cond.HeaderName = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(part), "$h_"), ":")
	default:
		return rules.Condition{}, false
	}
	return cond, true
}

func mapCPanelMatchOp(match string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(match)) {
	case "contains":
		return "contains", true
	case "does not contain":
		return "not_contains", true
	case "is":
		return "equals", true
	case "is not":
		return "not_equals", true
	case "begins":
		return "begins_with", true
	case "does not begin":
		return "not_begins_with", true
	case "ends":
		return "ends_with", true
	case "does not end":
		return "not_ends_with", true
	case "matches":
		return "regex", true
	case "does not match":
		return "not_regex", true
	case "is above":
		return "gt", true
	case "is below":
		return "lt", true
	default:
		return "", false
	}
}

func mapCPanelFilterAction(action, dest string) (rules.Action, bool) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "fail":
		return rules.Action{Type: "block_logged", Value: strings.TrimSpace(dest)}, true
	case "finish":
		return rules.Action{Type: "allow"}, true
	case "deliver":
		dest = strings.TrimSpace(dest)
		if dest == "" || strings.HasPrefix(dest, "|") {
			return rules.Action{}, false
		}
		return rules.Action{Type: "forward", Value: strings.ToLower(dest)}, true
	case "save":
		d := strings.ToLower(strings.TrimSpace(dest))
		if d == "/dev/null" {
			return rules.Action{Type: "discard_logged", Value: "Discarded by migrated filter"}, true
		}
		// Moving into a subfolder is not supported as a hook action yet; flag for review
		return rules.Action{}, false
	default:
		return rules.Action{}, false
	}
}

// ParseMaildirFilename validates a Dovecot Maildir message filename and returns its immutable baseKey and IMAP flags.
func ParseMaildirFilename(name string) (baseKey string, flags []imap.Flag, ok bool) {
	if name == "" || strings.HasPrefix(name, ".") {
		return "", nil, false
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "dovecot") || lower == "maildirsize" || lower == "subscriptions" || lower == "maildirfolder" {
		return "", nil, false
	}
	base := name
	if idx := strings.Index(name, ":2,"); idx >= 0 {
		base = name[:idx]
		flagChars := name[idx+3:]
		for _, ch := range flagChars {
			switch ch {
			case 'S':
				flags = append(flags, imap.FlagSeen)
			case 'R':
				flags = append(flags, imap.FlagAnswered)
			case 'F':
				flags = append(flags, imap.FlagFlagged)
			case 'D':
				flags = append(flags, imap.FlagDraft)
			case 'T':
				flags = append(flags, imap.FlagDeleted)
			}
		}
	}
	if base == "" {
		return "", nil, false
	}
	return base, flags, true
}

// MapMaildirFolder converts a cPanel Dovecot relative folder directory name (`""`, `".Sent"`, `".Sub.Leaf"`) into normalized IMAP name + role.
func MapMaildirFolder(maildirRel string) (imapName string, role string) {
	if maildirRel == "" || maildirRel == "." {
		return "INBOX", "inbox"
	}
	clean := strings.TrimPrefix(maildirRel, ".")
	switch strings.ToLower(clean) {
	case "sent", "sent items", "sent messages":
		return "Sent Items", "sent"
	case "drafts", "draft":
		return "Drafts", "drafts"
	case "trash", "deleted items", "deleted messages", "bin":
		return "Deleted Items", "trash"
	case "junk", "spam", "junk e-mail", "junk email", "bulk mail":
		return "Junk Mail", "junk"
	case "archive", "archives":
		return "Archive", "archive"
	}
	// Dovecot uses '.' as hierarchy delimiter in Maildir directory names.
	parts := strings.Split(clean, ".")
	for i := range parts {
		parts[i] = strings.ReplaceAll(parts[i], "/", "-")
	}
	return strings.Join(parts, "/"), "custom"
}

// DecodeAndNormalizeMIME transparently decompresses gzip Maildir blobs and normalizes line endings to RFC 5322 CRLF.
func DecodeAndNormalizeMIME(raw []byte) (normalized []byte, msgID string, msgDate time.Time, err error) {
	data := raw
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gz, gErr := gzip.NewReader(bytes.NewReader(data))
		if gErr != nil {
			return nil, "", time.Time{}, gErr
		}
		defer gz.Close()
		decompressed, rErr := io.ReadAll(io.LimitReader(gz, 64*1024*1024))
		if rErr != nil {
			return nil, "", time.Time{}, rErr
		}
		data = decompressed
	}

	// Normalize LF -> CRLF without doubling existing CRLF.
	var out bytes.Buffer
	out.Grow(len(data) + len(data)/40)
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' && (i == 0 || data[i-1] != '\r') {
			out.WriteByte('\r')
		}
		out.WriteByte(data[i])
	}
	norm := out.Bytes()

	// Best-effort parse RFC 5322 Message-ID & Date headers for deduplication and IMAP INTERNALDATE fallback.
	if m, pErr := mail.ReadMessage(bytes.NewReader(norm)); pErr == nil {
		msgID = strings.TrimSpace(m.Header.Get("Message-ID"))
		if d, dErr := m.Header.Date(); dErr == nil && !d.IsZero() {
			msgDate = d
		}
	}
	return norm, msgID, msgDate, nil
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// MaildirSubdirs lists the Maildir subdirectories scanned for messages.
var MaildirSubdirs = []string{"cur", "new"}

// JoinClean safely joins Maildir paths using slash separators for remote POSIX SFTP.
func JoinClean(parts ...string) string {
	return filepath.ToSlash(filepath.Join(parts...))
}
